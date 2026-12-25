package com.meowx.rustcore;

import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.Handler;
import android.os.Looper;
import java.io.Closeable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class RustTunnel implements Closeable {
    static { System.loadLibrary("meow_rust_tunnel"); }
    public interface ExitListener {
        void onUnexpectedExit(RustTunnel tunnel, String reason);
    }

    private final ExitListener exitListener;
    private final VpnService service;
    private volatile Network underlying;
    private long handle;

    public RustTunnel(VpnService service, Network underlying, ParcelFileDescriptor tun,
                      String yaml, int localIPv4, int mtu, boolean networkHandover,
                      ExitListener exitListener) throws IOException {
        this.exitListener = exitListener;
        this.service = service;
        this.underlying = underlying;
        this.handle = start(tun.getFd(), yaml.getBytes(StandardCharsets.UTF_8), localIPv4, mtu, networkHandover);
    }

    // Native close joins the worker. Dispatch off that worker before replacing it.
    private void workerExited(String reason) {
        new Handler(Looper.getMainLooper()).post(() -> exitListener.onUnexpectedExit(this, reason));
    }

    private byte[] meshIdentity(String namespace, byte[] fresh) throws Exception {
        return MeshIdentity.load(service, namespace, fresh);
    }

    private String networkLabel() {
        android.net.ConnectivityManager cm=service.getSystemService(android.net.ConnectivityManager.class);
        android.net.NetworkCapabilities caps=cm==null || underlying==null?null:cm.getNetworkCapabilities(underlying);
        if(caps==null) return "";
        if(caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) return "Wi-Fi";
        if(caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) return "移动网络";
        if(caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) return "以太网";
        return "其他网络";
    }
    /** 记进本机事件的网络说明：类型 · 网卡 · 网络编号；网络已断开、系统没验证能上网时注明 */
    private String networkDetail() {
        Network current = underlying;
        if (current == null) return "没有可用的物理网络";
        android.net.ConnectivityManager cm = service.getSystemService(android.net.ConnectivityManager.class);
        if (cm == null) return "#" + current;
        android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(current);
        android.net.LinkProperties links = cm.getLinkProperties(current);
        StringBuilder out = new StringBuilder(caps == null ? "已断开的网络" : networkLabel());
        if (links != null && links.getInterfaceName() != null) out.append(" · ").append(links.getInterfaceName());
        out.append(" · #").append(current);
        if (caps != null && !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
            out.append(" · 系统未验证可上网");
        }
        return out.toString();
    }
    private byte[] resolve6(String host) throws IOException {
        Network current = underlying;
        if (current == null) throw new IOException("A physical Network is required for proxy DNS");
        java.io.ByteArrayOutputStream ips = new java.io.ByteArrayOutputStream();
        for (java.net.InetAddress address : current.getAllByName(host)) {
            byte[] raw = address.getAddress();
            if (raw.length == 16) ips.write(raw);
        }
        return ips.toByteArray();
    }

    private int[] resolve4(String host) throws IOException {
        Network current = underlying;
        if (current == null) throw new IOException("A physical Network is required for proxy DNS");
        java.util.ArrayList<Integer> result = new java.util.ArrayList<>();
        for (java.net.InetAddress address : current.getAllByName(host)) {
            byte[] raw = address.getAddress();
            if (raw.length == 4) result.add(java.nio.ByteBuffer.wrap(raw).getInt());
        }
        int[] ips = new int[result.size()];
        for (int i = 0; i < ips.length; i++) ips[i] = result.get(i);
        return ips;
    }

    private boolean bindOverlaySocket(int fd, int local, int target) throws IOException {
        return bindOverlaySocket(fd, java.nio.ByteBuffer.allocate(4).putInt(local).array(),
                java.nio.ByteBuffer.allocate(4).putInt(target).array());
    }
    private boolean bindOverlaySocket(int fd, byte[] address, byte[] target) throws IOException {
        android.net.ConnectivityManager cm = service.getSystemService(android.net.ConnectivityManager.class);
        java.net.InetAddress destination = java.net.InetAddress.getByAddress(target);
        for (Network network : cm.getAllNetworks()) {
            android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            android.net.LinkProperties links = cm.getLinkProperties(network);
            if (caps == null || links == null || !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) continue;
            boolean ours = false;
            for (android.net.LinkAddress link : links.getLinkAddresses()) {
                if (java.util.Arrays.equals(address, link.getAddress().getAddress())) ours = true;
            }
            // 不用 stream()：它是 API 24 起才有，安卓 6 上会 NoSuchMethodError
            boolean routed = false;
            for (android.net.RouteInfo route : links.getRoutes()) routed |= route.matches(destination);
            if (!ours || !routed) continue;
            try (ParcelFileDescriptor copy = ParcelFileDescriptor.fromFd(fd)) {
                network.bindSocket(copy.getFileDescriptor());
                return true;
            }
        }
        return false;
    }

    private String flowOwner(int protocol, String src, int srcPort, String dst, int dstPort) {
        if (android.os.Build.VERSION.SDK_INT < 29) return "";
        try {
            android.net.ConnectivityManager cm = service.getSystemService(android.net.ConnectivityManager.class);
            int uid = cm.getConnectionOwnerUid(protocol, new java.net.InetSocketAddress(src, srcPort),
                    new java.net.InetSocketAddress(dst, dstPort));
            if (uid < 0) return "";
            String[] packages = service.getPackageManager().getPackagesForUid(uid);
            if (packages == null || packages.length != 1) return uid + "||";
            String name = packages[0];
            String path = "";
            try {
                path = service.getPackageManager().getApplicationInfo(name, 0).sourceDir;
            } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
                // A package can disappear after the socket owner has been queried.
            }
            return uid + "|" + name + "|" + path;
        } catch (RuntimeException ignored) {
            return "";
        }
    }

    private boolean protectSocket(int fd) throws IOException {
        if (!service.protect(fd)) {
            android.util.Log.w("MeowRustTun", "VpnService.protect refused an outbound socket");
            return false;
        }
        Network current = underlying;
        if (current != null) {
            try (ParcelFileDescriptor copy = ParcelFileDescriptor.fromFd(fd)) {
                current.bindSocket(copy.getFileDescriptor());
            } catch (IOException e) {
                android.util.Log.w("MeowRustTun", "Cannot bind outbound socket to its underlying network", e);
                throw e;
            }
        }
        return true;
    }

    public synchronized boolean changeNetwork(Network network) {
        if (handle == 0) return false;
        underlying = network;
        return rebind(handle);
    }

    private static native boolean rebind(long handle);

    /** Swaps the configuration without rebuilding the tunnel. False means the caller must close and restart. */
    public synchronized boolean reload(String yaml) throws IOException {
        if (handle == 0) return false;
        return reload(handle, yaml.getBytes(StandardCharsets.UTF_8));
    }

    private static native boolean reload(long handle, byte[] yaml) throws IOException;

    @Override public synchronized void close() {
        if (handle != 0) {
            stop(handle);
            handle = 0;
        }
    }

    private native long start(int fd, byte[] yaml, int localIPv4, int mtu, boolean networkHandover) throws IOException;
    private static native void stop(long handle);
}

