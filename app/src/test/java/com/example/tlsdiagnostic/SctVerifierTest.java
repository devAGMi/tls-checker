package com.example.tlsdiagnostic;
import java.util.HexFormat;
import java.util.Arrays;
import java.io.IOException;

public final class SctVerifierTest {
    public static void main(String[] args) throws Exception {
        // Synthetic DER container tests, not certificates or valid SCTs.
        HexFormat h = HexFormat.of();
        // Build a structurally valid test extension list instead of relying on hard-coded lengths.
        byte[] input = h.parseHex("301c020101a3173015300e060a2b06010401d6790204020400300306012a");
        byte[] expected = h.parseHex("300c020101a3073005300306012a");
        if (!Arrays.equals(SctVerifier.withoutSctExtension(input),expected)) throw new AssertionError("TBS reconstruction");
        try { SctVerifier.withoutSctExtension(expected); throw new AssertionError("Missing SCT accepted"); }
        catch (IOException ok) {}
        try { SctVerifier.withoutSctExtension(Arrays.copyOf(input,input.length-1)); throw new AssertionError("Truncation accepted"); }
        catch (IOException ok) {}
        System.out.println("SCT TBS reconstruction tests passed");
    }
}
