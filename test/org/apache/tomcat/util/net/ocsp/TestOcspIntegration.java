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

package org.apache.tomcat.util.net.ocsp;

import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Signature;
import java.security.cert.CRLReason;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateRevokedException;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.EnumSet;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import javax.net.ssl.CertPathTrustManagerParameters;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;

import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.net.Constants;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.TesterSupport;
import org.apache.tomcat.util.net.jsse.PEMFile;
import org.apache.tomcat.util.net.openssl.OpenSSLConf;
import org.apache.tomcat.util.net.openssl.OpenSSLConfCmd;
import org.apache.tomcat.util.net.openssl.OpenSSLStatus;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;


@RunWith(Parameterized.class)
public class TestOcspIntegration extends TomcatBaseTest {

    private static final String CA_CERTIFICATE_PATH = "ca-cert.pem";
    private static final String SERVER_CERTIFICATE_PATH = "server-cert.pem";
    private static final String SERVER_CERTIFICATE_KEY_PATH = "server-key.pem";
    private static final String TRUSTSTORE_PATH = "trustStore.p12";
    private static final String TRUSTSTORE_PASS = "trust-password";
    private static final String KEYSTORE_TYPE = "PKCS12";
    private static final String OCSP_SERVER_CERT_GOOD_RESPONSE = "ocsp-good.der";
    private static final String OCSP_SERVER_CERT_REVOKED_RESPONSE = "ocsp-revoked.der";
    private static final String CLIENT_KEYSTORE_PATH = "client-keystore.p12";
    private static final String CLIENT_KEYSTORE_PASS = "client-password";
    private static final String OCSP_CLIENT_CERT_GOOD_RESPONSE = "ocsp-client-good.der";
    private static final String OCSP_CLIENT_CERT_REVOKED_RESPONSE = "ocsp-client-revoked.der";
    private static final String OCSP_RESPONDER_KEY_PATH = "ocsp-responder-key.pem";
    /*
     * DER encoded OCSPResponse (RFC 6960, section 4.2.1) that only contains an unsuccessful responseStatus.
     */
    private static final byte[] OCSP_RESPONSE_MALFORMED_REQUEST = { 0x30, 0x03, 0x0A, 0x01, 0x01 };
    private static final byte[] OCSP_RESPONSE_INTERNAL_ERROR = { 0x30, 0x03, 0x0A, 0x01, 0x02 };
    private static final byte[] OCSP_RESPONSE_TRY_LATER = { 0x30, 0x03, 0x0A, 0x01, 0x03 };
    private static final byte[] OCSP_RESPONSE_SIG_REQUIRED = { 0x30, 0x03, 0x0A, 0x01, 0x05 };
    private static final byte[] OCSP_RESPONSE_UNAUTHORIZED = { 0x30, 0x03, 0x0A, 0x01, 0x06 };
    private static final DateTimeFormatter GENERALIZED_TIME =
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);

    @Parameterized.Parameters(name = "{0}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        /*
         * Future JSSE testing
         parameterSets.add(new Object[] {
                "JSSE", Boolean.FALSE, "org.apache.tomcat.util.net.jsse.JSSEImplementation"});
         */
        /*
         * Disabled until a Tomcat Native release (2.0.10 onwards) is available with the OCSP fix
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, "org.apache.tomcat.util.net.openssl.OpenSSLImplementation"});
        */
        parameterSets.add(new Object[] {
                "OpenSSL-FFM", Boolean.TRUE, "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation"});

        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public String sslImplementationName;


    @Test
    public void testOcspGood_ClientVerifiesServerCertificateOnly() throws Exception {
        Assert.assertEquals(HttpServletResponse.SC_OK, testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, false, true));
    }

    @Test
    public void testOcspGood_Mutual() throws Exception {
        testOCSPWithClientResponder(OCSP_CLIENT_CERT_GOOD_RESPONSE, () -> Assert.assertEquals(HttpServletResponse.SC_OK,
                testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, true)));
    }

    @Test
    public void testOcspGood_ServerVerifiesClientCertificateOnly() throws Exception {
        testOCSPWithClientResponder(OCSP_CLIENT_CERT_GOOD_RESPONSE, () -> Assert.assertEquals(HttpServletResponse.SC_OK,
                testOCSP(OCSP_SERVER_CERT_REVOKED_RESPONSE, true, false)));
    }

    @Test(expected = CertificateRevokedException.class)
    public void testOcspRevoked_ClientVerifiesServerCertificateOnly() throws Exception {
        try {
            testOCSP(OCSP_SERVER_CERT_REVOKED_RESPONSE, false, true);
        } catch (SSLHandshakeException sslHandshakeException) {
            handleExceptionWhenRevoked(sslHandshakeException);
        }
    }

    @Test(expected = CertificateRevokedException.class)
    public void testOcspRevoked_Mutual() throws Exception {
        try {
            // The exception is thrown before server side verification, while client does OCSP verification.
            testOCSP(OCSP_SERVER_CERT_REVOKED_RESPONSE, true, true);
        } catch (SSLHandshakeException sslHandshakeException) {
            handleExceptionWhenRevoked(sslHandshakeException);
        }
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspRevoked_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        testOCSPWithClientResponder(OCSP_CLIENT_CERT_REVOKED_RESPONSE,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspTamperedSignature_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        // A good response for the client certificate that has been modified after it was signed
        testOCSPWithClientResponder(OCSP_CLIENT_CERT_GOOD_RESPONSE, true,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspOtherCertificate_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        // A valid response that does not contain a status for the client certificate
        testOCSPWithClientResponder(OCSP_SERVER_CERT_GOOD_RESPONSE,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspUnknown_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        Assume.assumeTrue("The OCSP responder key is required to sign a response with an unknown status",
                new File(getPath(OCSP_RESPONDER_KEY_PATH)).isFile());
        // A valid, signed response that reports the status of the client certificate as unknown. Not soft-failable.
        testOCSPWithClientResponder(Files.readAllBytes(new File(getPath(OCSP_CLIENT_CERT_GOOD_RESPONSE)).toPath()),
                fakeOcspResponder -> fakeOcspResponder.unknownStatus = true,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspUnauthorized_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        // Not soft-failable
        testOCSPWithRawClientResponse(OCSP_RESPONSE_UNAUTHORIZED, HttpServletResponse.SC_OK,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspMalformedRequest_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        // Not soft-failable
        testOCSPWithRawClientResponse(OCSP_RESPONSE_MALFORMED_REQUEST, HttpServletResponse.SC_OK,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspSigRequired_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        // Not soft-failable
        testOCSPWithRawClientResponse(OCSP_RESPONSE_SIG_REQUIRED, HttpServletResponse.SC_OK,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test
    public void testOcspTryLater_ServerVerifiesClientCertificateOnly() throws Exception {
        // Soft-failable: consistent with JSSE
        testOCSPWithRawClientResponse(OCSP_RESPONSE_TRY_LATER, HttpServletResponse.SC_OK,
                () -> Assert.assertEquals(HttpServletResponse.SC_OK,
                        testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false)));
    }

    @Test
    public void testOcspInternalError_ServerVerifiesClientCertificateOnly() throws Exception {
        // Soft-failable: consistent with JSSE
        testOCSPWithRawClientResponse(OCSP_RESPONSE_INTERNAL_ERROR, HttpServletResponse.SC_OK,
                () -> Assert.assertEquals(HttpServletResponse.SC_OK,
                        testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false)));
    }

    @Test(expected = SSLHandshakeException.class)
    public void testOcspHttpError_ServerVerifiesClientCertificateOnly() throws Exception {
        Assume.assumeFalse("BoringSSL does not support OCSP in a compatible way",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
        // The responder fails with an HTTP error rather than returning an OCSP response
        testOCSPWithRawClientResponse(OCSP_RESPONSE_INTERNAL_ERROR, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                () -> testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, true, false));
    }

    @Test
    public void testOcsp_NoVerification() throws Exception {
        testOCSPWithClientResponder(OCSP_CLIENT_CERT_REVOKED_RESPONSE, () -> Assert
                .assertEquals(HttpServletResponse.SC_OK, testOCSP(OCSP_SERVER_CERT_REVOKED_RESPONSE, false, false)));
    }

    @Test
    public void testOcspResponderUrlDiscoveryViaCertificateAIA() throws Exception {
        final int ocspPort = 8888;
        Assume.assumeTrue("Port " + ocspPort + " is not available.", isPortAvailable(ocspPort));
        Assert.assertEquals(HttpServletResponse.SC_OK,
                testOCSP(OCSP_SERVER_CERT_GOOD_RESPONSE, false, true, true, ocspPort));
    }

    public static void testLongUrlForOcspViaAIAWithTomcatNative(Tomcat tomcat) throws Exception {
        final int ocspResponderPortForClient = 8889;
        Assume.assumeTrue("Port " + ocspResponderPortForClient + " is not available.", isPortAvailable(ocspResponderPortForClient));
        try (FakeOcspResponder fakeOcspResponder = new FakeOcspResponder(true, "/ocsp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                Files.readAllBytes(new File(getPath(OCSP_CLIENT_CERT_REVOKED_RESPONSE)).toPath()), ocspResponderPortForClient)) {
            fakeOcspResponder.start();
            testOCSP(tomcat, OCSP_SERVER_CERT_GOOD_RESPONSE, true, false, false, 0,
                    "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", true);
        }
    }

    @FunctionalInterface
    private interface TestOCSPAction {
        void execute() throws Exception;
    }

    private void testOCSPWithClientResponder(String clientResponsePath, TestOCSPAction testOCSPAction)
            throws Exception {
        testOCSPWithClientResponder(clientResponsePath, false, testOCSPAction);
    }

    private void testOCSPWithClientResponder(String clientResponsePath, boolean tamperSignature,
            TestOCSPAction testOCSPAction) throws Exception {
        testOCSPWithClientResponder(Files.readAllBytes(new File(getPath(clientResponsePath)).toPath()),
                fakeOcspResponder -> fakeOcspResponder.tamperSignature = tamperSignature, testOCSPAction);
    }

    /*
     * The provided response is returned as is, without being refreshed and signed again.
     */
    private void testOCSPWithRawClientResponse(byte[] clientResponse, int httpStatus, TestOCSPAction testOCSPAction)
            throws Exception {
        testOCSPWithClientResponder(clientResponse, fakeOcspResponder -> {
            fakeOcspResponder.rawResponse = true;
            fakeOcspResponder.httpStatus = httpStatus;
        }, testOCSPAction);
    }

    private void testOCSPWithClientResponder(byte[] clientResponse, Consumer<FakeOcspResponder> configurer,
            TestOCSPAction testOCSPAction) throws Exception {
        final int ocspResponderPortForClient = 8889;
        Assume.assumeTrue("Port " + ocspResponderPortForClient + " is not available.",
                isPortAvailable(ocspResponderPortForClient));
        try (FakeOcspResponder fakeOcspResponder = new FakeOcspResponder(clientResponse, ocspResponderPortForClient)) {
            configurer.accept(fakeOcspResponder);
            fakeOcspResponder.start();
            testOCSPAction.execute();
        }
    }

    private int testOCSP(String pathToOcspResponse, boolean serverSideVerificationEnabled,
            boolean clientSideOcspVerificationEnabled) throws Exception {
        return testOCSP(pathToOcspResponse, serverSideVerificationEnabled, clientSideOcspVerificationEnabled, false, 0);
    }

    private int testOCSP(String pathToOcspResponse, boolean serverSideVerificationEnabled,
                                boolean clientSideOcspVerificationEnabled, boolean clientDiscoversResponderFromAIA, int ocspResponderPort)
        throws Exception {
        return testOCSP(getTomcatInstance(), pathToOcspResponse, serverSideVerificationEnabled,
            clientSideOcspVerificationEnabled, clientDiscoversResponderFromAIA, ocspResponderPort,
            sslImplementationName, useOpenSSL);
    }

    private static int testOCSP(Tomcat tomcat, String pathToOcspResponse, boolean serverSideVerificationEnabled,
            boolean clientSideOcspVerificationEnabled, boolean clientDiscoversResponderFromAIA, int ocspResponderPort,
                                String sslImplementationName, boolean useOpenSSL)
            throws Exception {

        File certificateFile = new File(getPath(SERVER_CERTIFICATE_PATH));
        File certificateKeyFile = new File(getPath(SERVER_CERTIFICATE_KEY_PATH));
        File certificateChainFile = new File(getPath(CA_CERTIFICATE_PATH));
        initSsl(tomcat, serverSideVerificationEnabled, certificateFile, certificateKeyFile, certificateChainFile,
                sslImplementationName);

        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);

        Context context = tomcat.addContext("", null);
        Tomcat.addServlet(context, "simple", new TesterSupport.SimpleServlet());
        context.addServletMappingDecoded("/", "simple");

        KeyStore trustStore = KeyStore.getInstance(KEYSTORE_TYPE);
        String trustStorePass = Files.readString(new File(getPath(TRUSTSTORE_PASS)).toPath()).trim();
        trustStore.load(new FileInputStream(new File(getPath(TRUSTSTORE_PATH)).getAbsolutePath()),
                trustStorePass.toCharArray());
        KeyStore clientKeystore = KeyStore.getInstance(KEYSTORE_TYPE);
        String clientKeystorePass = Files.readString(new File(getPath(CLIENT_KEYSTORE_PASS)).toPath()).trim();
        clientKeystore.load(new FileInputStream(new File(getPath(CLIENT_KEYSTORE_PATH)).getAbsolutePath()),
                clientKeystorePass.toCharArray());
        byte[] ocspResponse = Files.readAllBytes(new File(getPath(pathToOcspResponse)).toPath());
        try (FakeOcspResponder fakeOcspResponder = new FakeOcspResponder(ocspResponse, ocspResponderPort)) {
            fakeOcspResponder.start();
            tomcat.start();

            URL url = new URI("https://127.0.0.1:" + tomcat.getConnector().getLocalPort() + "/").toURL();
            HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
            SSLSocketFactory sslSocketFactory;
            if (clientSideOcspVerificationEnabled) {
                sslSocketFactory = buildClientSslSocketFactoryWithOcsp(
                        clientDiscoversResponderFromAIA ? null : fakeOcspResponder.url(), trustStore, clientKeystore,
                        clientKeystorePass);
            } else {
                sslSocketFactory = buildClientSslSocketFactoryNoOcsp(trustStore, clientKeystore, clientKeystorePass);
            }
            connection.setSSLSocketFactory(sslSocketFactory);
            connection.connect();
            return connection.getResponseCode();
        } finally {
            tomcat.stop();
        }
    }

    private static void initSsl(Tomcat tomcat, boolean serverSideVerificationEnabled, File certificateFile,
            File certificateKeyFile, File certificateChainFile, String sslImplementationName) {
        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        connector.setProperty("SSLEnabled", "true");

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, SSLHostConfigCertificate.Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        certificate.setCertificateFile(certificateFile.getAbsolutePath());
        certificate.setCertificateKeyFile(certificateKeyFile.getAbsolutePath());
        certificate.setCertificateChainFile(certificateChainFile.getAbsolutePath());
        if (serverSideVerificationEnabled) {
            sslHostConfig.setCertificateVerification("required");
        } else {
            sslHostConfig.setCertificateVerification("optionalNoCA");
        }
        sslHostConfig.setCaCertificateFile(certificateChainFile.getAbsolutePath());
        if ("org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation".equals(sslImplementationName)) {
            // Need to use OpenSSLConf settings
            OpenSSLConf conf = new OpenSSLConf();
            sslHostConfig.setOpenSslConf(conf);
            // Verification
            OpenSSLConfCmd cmd = new OpenSSLConfCmd();
            cmd.setName("OCSP_VERIFY_FLAGS");
            cmd.setValue("16");
            conf.addCmd(cmd);
        }
        connector.addSslHostConfig(sslHostConfig);
    }

    private static SSLSocketFactory buildClientSslSocketFactoryWithOcsp(String ocspUrl, KeyStore trustStore,
            KeyStore clientKeystore, String clientKeystorePass) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(clientKeystore, clientKeystorePass.toCharArray());
        Set<TrustAnchor> trustAnchors = getTrustAnchorsFromKeystore(trustStore);
        PKIXRevocationChecker revocationChecker =(PKIXRevocationChecker) CertPathValidator.getInstance("PKIX").getRevocationChecker();
        if (ocspUrl != null) {
            revocationChecker.setOcspResponder(new URI(ocspUrl));
        }
        revocationChecker.setOptions(EnumSet.of(PKIXRevocationChecker.Option.NO_FALLBACK));

        PKIXBuilderParameters pkix = new PKIXBuilderParameters(trustAnchors, new X509CertSelector());
        pkix.addCertPathChecker(revocationChecker);

        TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance("PKIX");
        trustManagerFactory.init(new CertPathTrustManagerParameters(pkix));
        return initSSLContext(kmf, trustManagerFactory).getSocketFactory();
    }

    private static SSLSocketFactory buildClientSslSocketFactoryNoOcsp(KeyStore trustStore, KeyStore clientKeystore,
            String clientKeystorePass) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(clientKeystore, clientKeystorePass.toCharArray());
        TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        return initSSLContext(kmf, trustManagerFactory).getSocketFactory();
    }

    private static SSLContext initSSLContext(KeyManagerFactory keyManagerFactory,
            TrustManagerFactory trustManagerFactory) throws Exception {
        SSLContext sslContext;
        if (TesterSupport.isTlsv13Available()) {
            sslContext = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_3);
        } else {
            sslContext = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        }
        sslContext.init(keyManagerFactory.getKeyManagers(), trustManagerFactory.getTrustManagers(), null);
        return sslContext;
    }

    private static Set<TrustAnchor> getTrustAnchorsFromKeystore(KeyStore keyStore) throws KeyStoreException {
        Set<TrustAnchor> trustAnchors = new HashSet<>();
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            Certificate certificate = keyStore.getCertificate(alias);
            if (certificate instanceof X509Certificate) {
                trustAnchors.add(new TrustAnchor((X509Certificate)certificate, null));
            }
        }
        return trustAnchors;
    }

    private static void handleExceptionWhenRevoked(Exception exception) throws Exception {
        if (exception.getCause().getCause() instanceof CertPathValidatorException cpe) {
            Assert.assertEquals("REVOKED", cpe.getReason().toString());
            Assert.assertTrue(cpe.toString().contains("reason: KEY_COMPROMISE"));
            // Some JDKs only expose CertPathValidatorException
            if (cpe.getCause() instanceof CertificateRevokedException) {
                throw (CertificateRevokedException) cpe.getCause();
            } else {
                throw new CertificateRevokedException(new Date(), CRLReason.KEY_COMPROMISE, new X500Principal(""), new HashMap<>());
            }
        }
    }

    /*
     * The OpenSSL based implementations reject OCSP responses that were
     * produced more than 15 minutes ago. When the key of the OCSP responder is
     * available (generate-ocsp-test-artifacts.sh provides it), the pre-generated
     * response is updated so it is produced now and it is then signed again.
     */
    private static byte[] refreshResponse(byte[] ocspResponse, boolean unknownStatus) throws Exception {
        byte[] der = ocspResponse.clone();
        File keyFile = new File(getPath(OCSP_RESPONDER_KEY_PATH));
        if (!keyFile.isFile()) {
            return der;
        }
        byte[] now = GENERALIZED_TIME.format(Instant.now()).getBytes(StandardCharsets.US_ASCII);
        int tbsStart = locateTbsResponseData(der);
        int[] element = parseElement(der, tbsStart);            // tbsResponseData
        int tbsEnd = element[0] + element[1];
        int pos = element[0];
        if ((der[pos] & 0xFF) == 0xA0) {
            pos = skipElement(der, pos);                        // version
        }
        pos = skipElement(der, pos);                            // responderID
        setTime(der, pos, now);                                 // producedAt
        pos = skipElement(der, pos);
        element = parseElement(der, pos);                       // responses
        pos = element[0];
        int responsesEnd = element[0] + element[1];
        while (pos < responsesEnd) {
            element = parseElement(der, pos);                   // SingleResponse
            int singlePos = skipElement(der, element[0]);       // certID
            if (unknownStatus && der[singlePos] == (byte) 0x80) {
                // Replace good [0] IMPLICIT NULL with unknown [2] IMPLICIT NULL
                der[singlePos] = (byte) 0x82;
            }
            singlePos = skipElement(der, singlePos);            // certStatus
            setTime(der, singlePos, now);                       // thisUpdate
            pos = element[0] + element[1];
        }
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(new PEMFile(keyFile.getAbsolutePath()).getPrivateKey());
        signature.update(der, tbsStart, tbsEnd - tbsStart);
        byte[] value = signature.sign();
        pos = skipElement(der, tbsEnd);                         // signatureAlgorithm
        element = parseElement(der, pos);                       // signature
        // The first byte of the BIT STRING is the number of unused bits
        Assert.assertEquals(element[1] - 1, value.length);
        System.arraycopy(value, 0, der, element[0] + 1, value.length);
        return der;
    }

    private static void setTime(byte[] der, int offset, byte[] time) {
        // GeneralizedTime with the format YYYYMMDDHHMMSSZ
        Assert.assertEquals(0x18, der[offset]);
        Assert.assertEquals(time.length, der[offset + 1]);
        System.arraycopy(time, 0, der, offset + 2, time.length);
    }

    /*
     * Modifies the signature of the BasicOCSPResponse contained in the provided
     * DER encoded OCSPResponse without changing the length of any element.
     */
    private static void tamperSignature(byte[] der) {
        int pos = skipElement(der, locateTbsResponseData(der)); // tbsResponseData
        pos = skipElement(der, pos);                            // signatureAlgorithm
        int[] element = parseElement(der, pos);                 // signature
        // The last byte of the signature value
        der[element[0] + element[1] - 1] ^= 0x01;
    }

    /*
     * Returns the offset of the tbsResponseData of the BasicOCSPResponse
     * contained in the provided DER encoded OCSPResponse.
     */
    private static int locateTbsResponseData(byte[] der) {
        int[] element = parseElement(der, 0);                   // OCSPResponse
        int pos = skipElement(der, element[0]);                 // responseStatus
        element = parseElement(der, pos);                       // [0] responseBytes
        element = parseElement(der, element[0]);                // ResponseBytes
        pos = skipElement(der, element[0]);                     // responseType
        element = parseElement(der, pos);                       // response
        element = parseElement(der, element[0]);                // BasicOCSPResponse
        return element[0];
    }

    /*
     * Returns the offset of the content and the length of the content of the
     * DER element (with a single byte tag) that starts at the provided offset.
     */
    private static int[] parseElement(byte[] der, int offset) {
        int pos = offset + 1;
        int length = der[pos++] & 0xFF;
        if (length > 0x80) {
            int lengthBytes = length & 0x7F;
            length = 0;
            for (int i = 0; i < lengthBytes; i++) {
                length = (length << 8) | (der[pos++] & 0xFF);
            }
        }
        return new int[] { pos, length };
    }

    private static int skipElement(byte[] der, int offset) {
        int[] element = parseElement(der, offset);
        return element[0] + element[1];
    }

    private static class FakeOcspResponder implements Closeable {
        private final byte[] ocspResponse;
        private HttpServer server;
        private int port;
        private boolean strictPath = false;
        private String path = "/ocsp";
        private boolean tamperSignature = false;
        private boolean unknownStatus = false;
        private boolean rawResponse = false;
        private int httpStatus = HttpServletResponse.SC_OK;

        FakeOcspResponder(boolean strictPath, String path, byte[] ocspResponse, int port) {
            this(ocspResponse, port);
            this.strictPath = strictPath;
            this.path = path;
        }

        FakeOcspResponder(byte[] ocspResponse, int port) {
            this.ocspResponse = ocspResponse;
            this.port = port;
        }

        void start() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
            server.createContext(this.path, httpExchange -> {
                if (strictPath) {
                    String path = httpExchange.getRequestURI().getPath();
                    if (!this.path.equals(path)) {
                        httpExchange.sendResponseHeaders(404, -1);
                        httpExchange.close();
                        return;
                    }
                }
                byte[] body;
                if (rawResponse) {
                    body = ocspResponse.clone();
                } else {
                    try {
                        body = refreshResponse(ocspResponse, unknownStatus);
                    } catch (Exception e) {
                        throw new IOException(e);
                    }
                }
                if (tamperSignature) {
                    tamperSignature(body);
                }
                Headers headers = httpExchange.getResponseHeaders();
                headers.add("Content-Type", "application/ocsp-response");
                httpExchange.sendResponseHeaders(httpStatus, body.length);
                try (OutputStream os = httpExchange.getResponseBody()) {
                    os.write(body);
                }
            });
            server.start();
            port = server.getAddress().getPort();
        }

        String url() {
            return "http://127.0.0.1:" + port + path;
        }
        @Override public void close() {
            if (server != null) {
                server.stop(0);
            }
        }
    }

    private static String getPath(String file) throws IOException {
        if (file == null) {
            return null;
        }
        String packageName = TestOcspIntegration.class.getPackageName();
        String path = packageName.replace(".", File.separator);
        File f = new File("test" + File.separator + path + File.separator + file);

        return f.getCanonicalPath();
    }

    @SuppressWarnings("unused")
    private static boolean isPortAvailable(int port) {
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            return true;
        } catch (IOException e) {
            return false;
        }
    }
}
