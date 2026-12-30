package com.demo.audit;

import org.junit.Test;

import java.io.IOException;

public class SmokeTest {

    // TP-16b: Hardcoded synthetic cloud AK inside src/test/** (MUST be flagged as test-secrets-only)
    private static final String TEST_OSS_AK = "LTAI5tTestLeakDemo11223344";

    // FP-8: Command execution inside src/test/** (MUST NOT be flagged as production command injection)
    @Test
    public void testLocalEcho() throws IOException {
        Runtime.getRuntime().exec(new String[]{"echo", "smoke-test", TEST_OSS_AK.substring(0, 4)});
    }
}
