package com.meowx.rustcore;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class MeshIdentity {
    private static final String ALIAS = "meow-rust-mesh-identity-v1";
    private MeshIdentity() {}

    static synchronized byte[] load(Context context, String namespace, byte[] fresh) throws Exception {
        File dir = new File(context.getNoBackupFilesDir(), "rust-mesh");
        if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) throw new IOException("mesh storage");
        byte[] aad = namespace.getBytes(StandardCharsets.UTF_8);
        StringBuilder name = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(aad))
            name.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        try (RandomAccessFile guard = new RandomAccessFile(new File(dir, "store.lock"), "rw");
             FileLock lock = guard.getChannel().lock()) {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            SecretKey key = (SecretKey)store.getKey(ALIAS, null);
            if (key == null) {
                KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).build());
                key = generator.generateKey();
            }
            AtomicFile file = new AtomicFile(new File(dir, name.toString()));
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            try {
                byte[] sealed = file.readFully();
                if (sealed.length != 12 + 96 + 16) throw new IOException("invalid mesh identity");
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Arrays.copyOf(sealed, 12)));
                cipher.updateAAD(aad);
                return cipher.doFinal(sealed, 12, sealed.length - 12);
            } catch (java.io.FileNotFoundException firstUse) {
                if (file.getBaseFile().exists()) throw firstUse;
            }
            if (fresh.length != 96) throw new IOException("invalid fresh identity");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            cipher.updateAAD(aad);
            byte[] sealed = cipher.doFinal(fresh);
            FileOutputStream out = file.startWrite();
            try {
                out.write(cipher.getIV());
                out.write(sealed);
                file.finishWrite(out);
            } catch (IOException e) {
                file.failWrite(out);
                throw e;
            }
            return fresh;
        }
    }
}
