package com.example.tlsdiagnostic;

import java.net.URI;

public final class LabUrlPolicyTest {
    private static void require(boolean condition) {
        if (!condition) throw new AssertionError("URL policy failed");
    }
    public static void main(String[] args) {
        URI lab = LabUrlPolicy.parse("https://lab.example");
        require(LabUrlPolicy.matches(lab, "https://LAB.example:443/"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example.other/"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example:8443/"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example/other"));
        require(!LabUrlPolicy.matches(lab, "http://lab.example/"));
        require(!LabUrlPolicy.matches(lab, "https://other@lab.example/"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example/?token=x"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example/#fragment"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example:0/"));
        require(!LabUrlPolicy.matches(lab, "https://lab.example:65536/"));
        require(LabUrlPolicy.matches(LabUrlPolicy.parse("https://lab.example:8443/test"), "https://lab.example:8443/test"));
        System.out.println("LabUrlPolicyTest: PASS (11 assertions)");
    }
}
