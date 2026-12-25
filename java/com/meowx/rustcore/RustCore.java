package com.meowx.rustcore;

/** 控制动作的入口，给不经 Dart FFI 的宿主（安卓 TV 版）用。请求与应答是 UTF-8 的 JSON：{id, method, data}。 */
public final class RustCore {
    static { System.loadLibrary("meow_rust_tunnel"); }
    private RustCore() {}

    /** 会阻塞（拉订阅、测延迟要联网），别在主线程上调。 */
    public static native byte[] action(byte[] request) throws java.io.IOException;
}
