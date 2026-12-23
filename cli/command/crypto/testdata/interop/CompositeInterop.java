// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0


import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.KeyGenerator;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Independent JCA exchanges. Arguments are the trusted local peer command. */
public final class CompositeInterop {
    private final DataInputStream input;
    private final DataOutputStream output;

    private CompositeInterop(Process peer) {
        input = new DataInputStream(peer.getInputStream());
        output = new DataOutputStream(peer.getOutputStream());
    }

    private byte[] read() throws IOException {
        int size = input.readInt();
        if (size <= 0 || size > 16384) {
            throw new IOException("invalid peer frame");
        }
        byte[] b = new byte[size];
        input.readFully(b);
        return b;
    }

    private void send(byte[] b) throws IOException {
        output.writeInt(b.length);
        output.write(b);
        output.flush();
    }

    private static byte[] digest(byte[] key) throws Exception {
        try {
            if (key.length != 32) {
                throw new IOException("unexpected KEM secret size");
            }
            return MessageDigest.getInstance("SHA-256").digest(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static void checkSecret(String oid, PrivateKey key, byte[] ct, byte[] expected) throws Exception {
        KeyGenerator engine = KeyGenerator.getInstance(oid, "BC");
        engine.init(new KEMExtractSpec.Builder(key, ct, "AES", 256).withNoKdf().build());
        if (!MessageDigest.isEqual(digest(engine.generateKey().getEncoded()), expected)) {
            throw new IOException("secret mismatch for " + oid);
        }
    }

    private boolean exchange(int number) throws Exception {
        String oid = new String(read(), StandardCharsets.US_ASCII);
        if (!oid.equals("1.3.6.1.5.5.7.6." + number)) {
            throw new IOException("unexpected profile or order");
        }
        KeyFactory factory = KeyFactory.getInstance(oid, "BC");
        byte[] spki = read();
        PublicKey peer = factory.generatePublic(new X509EncodedKeySpec(spki));
        if (!Arrays.equals(peer.getEncoded(), spki)) {
            throw new IOException("SPKI changed for " + oid);
        }
        byte[] privateDer = read();
        try {
            KeyPair ours = KeyPairGenerator.getInstance(oid, "BC").generateKeyPair();
            send(ours.getPublic().getEncoded());
            byte[] localPrivate = ours.getPrivate().getEncoded();
            try {
                send(localPrivate);
            } finally {
                Arrays.fill(localPrivate, (byte) 0);
            }
            KeyGenerator engine = KeyGenerator.getInstance(oid, "BC");
            engine.init(new KEMGenerateSpec.Builder(peer, "AES", 256).withNoKdf().build());
            SecretKeyWithEncapsulation result = (SecretKeyWithEncapsulation) engine.generateKey();
            byte[] ct = result.getEncapsulation();
            byte[] expected = digest(result.getEncoded());
            send(ct);
            send(expected);
            checkSecret(oid, ours.getPrivate(), read(), read());
            String goImport = new String(read(), StandardCharsets.US_ASCII);
            String bcImport = "ok";
            try {
                PrivateKey imported = factory.generatePrivate(new PKCS8EncodedKeySpec(privateDer));
                checkSecret(oid, imported, ct, expected);
            } catch (InvalidKeySpecException e) {
                bcImport = "unsupported";
            }
            System.out.printf("%s SPKI=both KEM=both BC-reads-PKCS8=%s Go-reads-PKCS8=%s%n",
                oid, bcImport, goImport);
            return bcImport.equals("ok") && goImport.equals("ok");
        } finally {
            Arrays.fill(privateDer, (byte) 0);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || Security.addProvider(new BouncyCastleProvider()) < 1) {
            throw new IllegalArgumentException("supply the local peer and an isolated BC provider");
        }
        Process peer = new ProcessBuilder(args).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            CompositeInterop test = new CompositeInterop(peer);
            boolean passed = true;
            for (int suffix = 55; suffix <= 66; ++suffix) {
                passed &= test.exchange(suffix);
            }
            if (peer.waitFor() != 0 || !passed) {
                throw new IOException("incomplete KEM interoperation");
            }
        } finally {
            peer.destroyForcibly();
        }
    }
}
