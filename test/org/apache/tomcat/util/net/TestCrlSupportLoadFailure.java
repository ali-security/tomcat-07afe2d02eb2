/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.compat.JrePlatform;

/*
 * The OpenSSL FFM implementation must refuse to start if the configured CRL(s) cannot be loaded, rather than logging
 * the error and continuing without the CRL, in which case revoked client certificates would be accepted.
 */
@RunWith(Parameterized.class)
public class TestCrlSupportLoadFailure extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION = "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    @Parameters(name = "{0} with OpenSSL trust {1}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.TRUE });
        parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.FALSE });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSLTrust;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        /*
         * On MacOS, these tests will only pass with FFM if OpenSSL is used. The version of LibreSSL provided does not
         * support CRLs.
         */
        if (JrePlatform.IS_MAC_OS) {
            Assume.assumeFalse("LibreSSL does not support CRLs",
                    Class.forName("org.apache.tomcat.util.openssl.openssl_h_Compatibility").getField("LIBRESSL")
                            .getBoolean(null));
        }
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, FFM_IMPLEMENTATION, true);
        TesterSupport.configureClientCertContext(tomcat, useOpenSSLTrust, TesterSupport.CLIENT_JKS,
                TesterSupport.CLIENT_CRL_JKS);
    }


    @Test
    public void testValidCrlFile() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(
                new File(TesterSupport.POPULATED_CRL).getAbsolutePath());

        // Control - a valid PEM CRL must not prevent start
        tomcat.start();
    }


    @Test
    public void testUnloadableCrlFile() throws Exception {
        /*
         * A DER encoded CRL exists on the file system (so the configuration is accepted) but OpenSSL cannot load it
         * as PEM.
         */
        File derCrl = createDerCrl();
        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(derCrl.getAbsolutePath());

        doTestStartFails(tomcat, derCrl.getAbsolutePath());
    }


    @Test
    public void testUnloadableCrlPath() throws Exception {
        // An empty path is passed through to OpenSSL which rejects it as an invalid directory
        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListPath("");

        doTestStartFails(tomcat, "[]");
    }


    private void doTestStartFails(Tomcat tomcat, String expectedInMessage) throws Exception {
        try {
            tomcat.start();
            Assert.fail("Tomcat started even though the configured CRL could not be loaded");
        } catch (LifecycleException e) {
            // Expected - check that the failure was caused by the CRL loading error
            Throwable t = e;
            boolean found = false;
            while (t != null && !found) {
                if (t instanceof IllegalArgumentException && t.getMessage() != null &&
                        t.getMessage().contains(expectedInMessage) && t.getMessage().contains("revocation")) {
                    found = true;
                }
                t = t.getCause();
            }
            Assert.assertTrue("Unexpected start failure cause", found);
        }
    }


    private File createDerCrl() throws Exception {
        String pem = new String(Files.readAllBytes(new File(TesterSupport.POPULATED_CRL).toPath()),
                StandardCharsets.US_ASCII);
        int start = pem.indexOf("-----BEGIN X509 CRL-----");
        int end = pem.indexOf("-----END X509 CRL-----");
        Assert.assertTrue(start >= 0 && end > start);
        String base64 = pem.substring(start + "-----BEGIN X509 CRL-----".length(), end);
        byte[] der = Base64.getMimeDecoder().decode(base64);

        File derCrl = new File(getTemporaryDirectory(), "populated-crl.der");
        Files.write(derCrl.toPath(), der);
        addDeleteOnTearDown(derCrl);
        return derCrl;
    }
}
