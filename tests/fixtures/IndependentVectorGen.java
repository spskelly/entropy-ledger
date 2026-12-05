import java.io.FileWriter;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Independent Java reference implementation of Entropy Ledger v1 framing,
 * OTP XOR, and binary Toeplitz MAC (SPECIFICATION.md Sections 4 & 5).
 *
 * Used strictly to generate independent golden test vectors (spec C01) so
 * expected and actual test values never originate from the same implementation.
 */
public class IndependentVectorGen {

    static int getBitMsb(byte[] data, int bitIndex) {
        int byteIdx = bitIndex / 8;
        int bitInByte = 7 - (bitIndex % 8);
        return (data[byteIdx] >> bitInByte) & 1;
    }

    static byte[] toeplitzTag(byte[] seed, byte[] mask, byte[] x, int n, int t) {
        byte[] tag = new byte[t / 8];
        for (int i = 0; i < t; i++) {
            int acc = 0;
            for (int j = 0; j < n; j++) {
                int sBit = getBitMsb(seed, n - 1 + i - j);
                int xBit = getBitMsb(x, j);
                acc ^= (sBit & xBit);
            }
            int bBit = getBitMsb(mask, i);
            int outBit = acc ^ bBit;
            if (outBit == 1) {
                tag[i / 8] |= (byte) (1 << (7 - (i % 8)));
            }
        }
        return tag;
    }

    static byte[] detBytes(int seedInit, int length) {
        // Simple deterministic synthetic fixture generator (SplitMix-style)
        long state = 0x9E3779B97F4A7C15L ^ (long) seedInit * 0xBF58476D1CE4E5B9L;
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            state += 0x9E3779B97F4A7C15L;
            long z = state;
            z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
            z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
            z = z ^ (z >>> 31);
            out[i] = (byte) (z & 0xFF);
        }
        return out;
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte v : b) {
            sb.append(String.format("%02x", v & 0xFF));
        }
        return sb.toString();
    }

    static String buildFullPacketJson(
            String name, int dir, byte[] epochId, long slotIndex,
            byte[] payloadBytes, int fixtureSeed) {
        byte[] frame = new byte[1024];
        frame[0] = 1; // type = text
        frame[1] = (byte) ((payloadBytes.length >> 8) & 0xFF);
        frame[2] = (byte) (payloadBytes.length & 0xFF);
        System.arraycopy(payloadBytes, 0, frame, 3, payloadBytes.length);

        byte[] pad = detBytes(fixtureSeed + 1, 1024);
        byte[] seed = detBytes(fixtureSeed + 2, 1072);
        byte[] mask = detBytes(fixtureSeed + 3, 16);

        byte[] ciphertext = new byte[1024];
        for (int i = 0; i < 1024; i++) {
            ciphertext[i] = (byte) (frame[i] ^ pad[i]);
        }

        ByteBuffer hdr = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN);
        hdr.put("EL01".getBytes(StandardCharsets.US_ASCII));
        hdr.put((byte) 1);
        hdr.put((byte) dir);
        hdr.putShort((short) 0);
        hdr.put(epochId);
        hdr.putLong(slotIndex);
        byte[] headerBytes = hdr.array();

        byte[] authInput = new byte[1056];
        System.arraycopy(headerBytes, 0, authInput, 0, 32);
        System.arraycopy(ciphertext, 0, authInput, 32, 1024);

        byte[] tag = toeplitzTag(seed, mask, authInput, 8448, 128);
        byte[] wire = new byte[1072];
        System.arraycopy(authInput, 0, wire, 0, 1056);
        System.arraycopy(tag, 0, wire, 1056, 16);

        return "    {\n"
                + "      \"name\": \"" + name + "\",\n"
                + "      \"direction\": " + dir + ",\n"
                + "      \"epoch_id_hex\": \"" + toHex(epochId) + "\",\n"
                + "      \"slot_index\": " + slotIndex + ",\n"
                + "      \"payload_hex\": \"" + toHex(payloadBytes) + "\",\n"
                + "      \"frame_hex\": \"" + toHex(frame) + "\",\n"
                + "      \"pad_hex\": \"" + toHex(pad) + "\",\n"
                + "      \"seed_hex\": \"" + toHex(seed) + "\",\n"
                + "      \"mask_hex\": \"" + toHex(mask) + "\",\n"
                + "      \"tag_hex\": \"" + toHex(tag) + "\",\n"
                + "      \"wire_hex\": \"" + toHex(wire) + "\"\n"
                + "    }";
    }

    public static void main(String[] args) throws Exception {
        // Mid-size vector crossing byte boundaries: n=24, t=16, seed bits = 39 -> 5 bytes (1 unused bit)
        byte[] midSeed = new byte[]{(byte) 0xA5, (byte) 0x3C, (byte) 0xF0, (byte) 0x19, (byte) 0x6E};
        byte[] midMask = new byte[]{(byte) 0x5A, (byte) 0xC3};
        byte[] midX = new byte[]{(byte) 0xDE, (byte) 0xAD, (byte) 0x42};
        byte[] midTag = toeplitzTag(midSeed, midMask, midX, 24, 16);

        byte[] epoch1 = detBytes(9001, 16);
        // Multi-byte UTF-8 ending at byte 1021: 1017 ASCII 'a' + 4-byte emoji U+1F680 (F0 9F 9A 80) = 1021 bytes
        byte[] maxMultiByte = new byte[1021];
        for (int i = 0; i < 1017; i++) maxMultiByte[i] = 'a';
        maxMultiByte[1017] = (byte) 0xF0;
        maxMultiByte[1018] = (byte) 0x9F;
        maxMultiByte[1019] = (byte) 0x9A;
        maxMultiByte[1020] = (byte) 0x80;

        byte[] bomAndNul = new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, 0x00, 'o', 'k'};

        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"generator\": \"IndependentVectorGen.java (OpenJDK 21)\",\n");
        json.append("  \"note\": \"Synthetic TEST vectors generated independently from SPECIFICATION.md v0.3-draft\",\n");
        json.append("  \"mid_size_vector\": {\n");
        json.append("    \"n\": 24,\n");
        json.append("    \"t\": 16,\n");
        json.append("    \"seed_hex\": \"" + toHex(midSeed) + "\",\n");
        json.append("    \"mask_hex\": \"" + toHex(midMask) + "\",\n");
        json.append("    \"x_hex\": \"" + toHex(midX) + "\",\n");
        json.append("    \"tag_hex\": \"" + toHex(midTag) + "\"\n");
        json.append("  },\n");
        json.append("  \"v1_packets\": [\n");
        json.append(buildFullPacketJson("empty_L0_dir0_slot0", 0, epoch1, 0L, new byte[0], 100)).append(",\n");
        json.append(buildFullPacketJson("single_byte_L1_dir1_slot42", 1, epoch1, 42L, new byte[]{'A'}, 200)).append(",\n");
        json.append(buildFullPacketJson("max_multibyte_L1021", 0, epoch1, 999999L, maxMultiByte, 300)).append(",\n");
        json.append(buildFullPacketJson("bom_and_nul_preserved", 1, epoch1, 7L, bomAndNul, 400)).append("\n");
        json.append("  ]\n");
        json.append("}\n");

        try (FileWriter fw = new FileWriter(args[0], StandardCharsets.UTF_8)) {
            fw.write(json.toString());
        }
        System.out.println("Generated independent vectors: " + args[0]);
    }
}
