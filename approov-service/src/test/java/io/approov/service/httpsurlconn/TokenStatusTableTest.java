package io.approov.service.httpsurlconn;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;

import com.criticalblue.approovsdk.Approov;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.net.URL;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Collections;

import javax.net.ssl.HttpsURLConnection;

/**
 * The outcome of a request for each token fetch status, under CLOSE_FAILURE and ALWAYS_PROCEED: whether the
 * request is aborted or delivered, the token header it carries and the value of a secure string placeholder.
 * A secure string is substituted only for a token fetch SUCCESS or UNPROTECTED_URL over https. For every other
 * status the placeholder stays as the app wrote it. A token fetch failure for a host that is not added to
 * Approov, which is not a key of the SDK pin set, sends the request untouched and never aborts it under the
 * standard mutators.
 */
public class TokenStatusTableTest {
    private static final String URL = "https://api.example.com/data";
    private static final String OTHER_URL = "https://other.example.net/data";
    private static final String PLACEHOLDER = "api-key-placeholder";
    private static final String SECRET = "real-api-key-value";

    private MockedStatic<Approov> approov;

    @Before
    public void setUp() {
        approov = Mockito.mockStatic(Approov.class);
        ApproovTestSupport.initializeApproovService(approov);
        // api.example.com is added to Approov, other.example.net is not
        approov.when(() -> Approov.getPins("public-key-sha256")).thenReturn(
                Collections.singletonMap("api.example.com", Collections.<String>emptyList()));
        Approov.TokenFetchResult secret = ApproovTestSupport.tokenResult(Approov.TokenFetchStatus.SUCCESS, "",
                SECRET, null);
        approov.when(() -> Approov.fetchSecureStringAndWait(PLACEHOLDER, null)).thenReturn(secret);
        ApproovService.addSubstitutionHeader("Api-Key", "Bearer ");
    }

    @After
    public void tearDown() {
        approov.close();
        ApproovService.reset();
    }

    private void answerToken(Approov.TokenFetchStatus status) {
        Approov.TokenFetchResult result = ApproovTestSupport.tokenResult(status,
                (status == Approov.TokenFetchStatus.SUCCESS) ? "jwt-token" : null, "", "trace-1");
        approov.when(() -> Approov.fetchApproovTokenAndWait(anyString())).thenReturn(result);
    }

    // the outcome of one request
    private static final class Outcome {
        ApproovException thrown;
        String token;
        String traceID;
        String apiKey;
        boolean followsRedirects;
    }

    private static Outcome send(HttpsURLConnection request) {
        request.setRequestProperty("Api-Key", "Bearer " + PLACEHOLDER);
        Outcome outcome = new Outcome();
        try {
            ApproovService.addApproov(request);
        } catch (ApproovException e) {
            outcome.thrown = e;
        }
        outcome.token = request.getRequestProperty("Approov-Token");
        outcome.traceID = request.getRequestProperty("Approov-TraceID");
        outcome.apiKey = request.getRequestProperty("Api-Key");
        outcome.followsRedirects = request.getInstanceFollowRedirects();
        return outcome;
    }

    // true if CLOSE_FAILURE aborts the status, with useApproovStatusIfNoToken off
    private static boolean closeFailureAborts(Approov.TokenFetchStatus status) {
        switch (status) {
            case SUCCESS:
            case NO_APPROOV_SERVICE:
            case UNKNOWN_URL:
            case UNPROTECTED_URL:
                return false;
            default:
                return true;
        }
    }

    // true if a delivered request carries the token header for the status
    private static boolean carriesTokenHeader(Approov.TokenFetchStatus status) {
        return (status != Approov.TokenFetchStatus.UNKNOWN_URL) && (status != Approov.TokenFetchStatus.UNPROTECTED_URL);
    }

    // true if the status lets secure strings be substituted
    private static boolean substitutes(Approov.TokenFetchStatus status) {
        return (status == Approov.TokenFetchStatus.SUCCESS) || (status == Approov.TokenFetchStatus.UNPROTECTED_URL);
    }

    // true if the status is a token fetch failure, which says nothing about the host
    private static boolean isFailure(Approov.TokenFetchStatus status) {
        return !substitutes(status) && (status != Approov.TokenFetchStatus.UNKNOWN_URL);
    }

    private void check(ApproovServiceMutator mutator, boolean statusInToken) throws Exception {
        for (Approov.TokenFetchStatus status : Approov.TokenFetchStatus.values()) {
            ApproovService.setServiceMutator(mutator);
            ApproovService.setUseApproovStatusIfNoToken(statusInToken);
            answerToken(status);

            // a host that is not added to Approov
            Outcome other = send(ApproovTestSupport.connection(OTHER_URL));
            String otherRow = mutator + " statusInToken=" + statusInToken + " " + status + " not added";
            if (isFailure(status) || (status == Approov.TokenFetchStatus.UNKNOWN_URL)) {
                assertNull(otherRow + " delivered", other.thrown);
                assertNull(otherRow + " token header", other.token);
                assertNull(otherRow + " trace header", other.traceID);
                assertEquals(otherRow + " placeholder", "Bearer " + PLACEHOLDER, other.apiKey);
                assertTrue(otherRow + " follows redirects", other.followsRedirects);
            } else {
                assertNull(otherRow + " delivered", other.thrown);
                assertEquals(otherRow + " placeholder", "Bearer " + SECRET, other.apiKey);
            }

            // a host that is added to Approov
            Outcome outcome = send(ApproovTestSupport.connection(URL));
            String row = mutator + " statusInToken=" + statusInToken + " " + status;

            boolean aborts = (mutator == ApproovServiceMutator.CLOSE_FAILURE) && closeFailureAborts(status)
                    && !(statusInToken && ApproovServiceMutator.isNetworkFailure(status));
            if (aborts) {
                if (ApproovServiceMutator.isNetworkFailure(status)) {
                    assertTrue(row + " aborts", outcome.thrown instanceof ApproovNetworkException);
                    assertSame(row, status, ((ApproovNetworkException) outcome.thrown).getTokenFetchStatus());
                } else {
                    assertTrue(row + " aborts", outcome.thrown instanceof ApproovFetchStatusException);
                    assertSame(row, status, ((ApproovFetchStatusException) outcome.thrown).getTokenFetchStatus());
                }
                assertNull(row + " token header", outcome.token);
                assertEquals(row + " placeholder", "Bearer " + PLACEHOLDER, outcome.apiKey);
                continue;
            }
            if (outcome.thrown != null)
                fail(row + " delivered, but threw " + outcome.thrown);

            String expectedToken = null;
            if (status == Approov.TokenFetchStatus.SUCCESS)
                expectedToken = "jwt-token";
            else if (carriesTokenHeader(status))
                expectedToken = statusInToken ? status.name() : "";
            assertEquals(row + " token header", expectedToken, outcome.token);
            assertEquals(row + " trace header", (expectedToken == null) ? null : "trace-1", outcome.traceID);
            assertEquals(row + " placeholder", substitutes(status) ? "Bearer " + SECRET : "Bearer " + PLACEHOLDER,
                    outcome.apiKey);
        }
    }

    @Test
    public void closeFailure() throws Exception {
        check(ApproovServiceMutator.CLOSE_FAILURE, false);
    }

    @Test
    public void closeFailureWithTheStatusInTheToken() throws Exception {
        check(ApproovServiceMutator.CLOSE_FAILURE, true);
    }

    @Test
    public void alwaysProceed() throws Exception {
        check(ApproovServiceMutator.ALWAYS_PROCEED, false);
    }

    @Test
    public void alwaysProceedWithTheStatusInTheToken() throws Exception {
        check(ApproovServiceMutator.ALWAYS_PROCEED, true);
    }

    @Test
    public void noSecureStringIsFetchedForAFailedTokenFetch() throws Exception {
        for (ApproovServiceMutator mutator : Arrays.asList(
                ApproovServiceMutator.CLOSE_FAILURE, ApproovServiceMutator.ALWAYS_PROCEED)) {
            ApproovService.setServiceMutator(mutator);
            ApproovService.setUseApproovStatusIfNoToken(true);
            for (Approov.TokenFetchStatus status : Approov.TokenFetchStatus.values()) {
                if (!substitutes(status)) {
                    answerToken(status);
                    send(ApproovTestSupport.connection(URL));
                }
            }
        }
        approov.verify(() -> Approov.fetchSecureStringAndWait(anyString(), any()), never());
    }

    @Test
    public void aHostNotAddedIsNeverAbortedByTheStandardDecisionsOfAnyMutator() throws Exception {
        answerToken(Approov.TokenFetchStatus.REJECTED);
        for (ApproovServiceMutator mutator : Arrays.asList(new ApproovServiceMutator() {
                }, new ApproovDefaultMessageSigning(), ApproovDefaultMessageSigning.combined())) {
            ApproovService.setServiceMutator(mutator);
            Outcome other = send(ApproovTestSupport.connection(OTHER_URL));
            assertNull(mutator.toString(), other.thrown);
            assertNull(mutator.toString(), other.token);
            // the same decisions still abort for a host that is added
            assertTrue(mutator.toString(), send(ApproovTestSupport.connection(URL)).thrown
                    instanceof ApproovFetchStatusException);
        }
    }

    @Test
    public void aCustomMutatorCanStillAbortARequestToAHostNotAdded() throws Exception {
        answerToken(Approov.TokenFetchStatus.NO_NETWORK);
        ApproovService.setServiceMutator(new ApproovServiceMutator() {
            @Override
            public boolean handleInterceptorFetchTokenResult(Approov.TokenFetchResult results, String url)
                    throws ApproovException {
                throw new ApproovException("my policy");
            }
        });
        assertEquals("my policy", send(ApproovTestSupport.connection(OTHER_URL)).thrown.getMessage());
    }

    @Test
    public void aHostNotAddedGetsNoHeadersWhateverACustomMutatorDecides() throws Exception {
        ApproovService.setServiceMutator(new ApproovServiceMutator() {
            @Override
            public boolean handleInterceptorFetchTokenResult(Approov.TokenFetchResult results, String url) {
                return true;
            }
        });
        for (Approov.TokenFetchStatus status : Approov.TokenFetchStatus.values()) {
            if (!isFailure(status) && (status != Approov.TokenFetchStatus.UNKNOWN_URL))
                continue;
            answerToken(status);
            Outcome other = send(ApproovTestSupport.connection(OTHER_URL));
            assertNull(status.name(), other.thrown);
            assertNull(status.name(), other.token);
            assertNull(status.name(), other.traceID);
        }
        // an UNKNOWN_URL host is not added to Approov, whatever the pin set lists
        answerToken(Approov.TokenFetchStatus.UNKNOWN_URL);
        assertNull(send(ApproovTestSupport.connection(URL)).token);
    }

    @Test
    public void aPinSetThatCannotBeReadListsNoHost() throws Exception {
        approov.when(() -> Approov.getPins("public-key-sha256")).thenThrow(new IllegalStateException("no pins"));
        answerToken(Approov.TokenFetchStatus.REJECTED);
        Outcome outcome = send(ApproovTestSupport.connection(URL));
        assertNull(outcome.thrown);
        assertNull(outcome.token);
    }

    @Test
    public void aRequestThatIsNotHttpsKeepsItsPlaceholders() throws Exception {
        for (Approov.TokenFetchStatus status : Arrays.asList(
                Approov.TokenFetchStatus.SUCCESS, Approov.TokenFetchStatus.UNPROTECTED_URL)) {
            answerToken(status);
            Outcome outcome = send(new CleartextConnection(new URL("http://api.example.com/data")));
            assertNull(status.name(), outcome.thrown);
            assertEquals(status.name(), "Bearer " + PLACEHOLDER, outcome.apiKey);
        }
        approov.verify(() -> Approov.fetchSecureStringAndWait(anyString(), any()), never());
    }

    // an HttpsURLConnection whose URL is not https, which never connects
    private static final class CleartextConnection extends HttpsURLConnection {
        CleartextConnection(URL url) {
            super(url);
        }

        @Override
        public void connect() {
        }

        @Override
        public void disconnect() {
        }

        @Override
        public boolean usingProxy() {
            return false;
        }

        @Override
        public String getCipherSuite() {
            return null;
        }

        @Override
        public Certificate[] getLocalCertificates() {
            return null;
        }

        @Override
        public Certificate[] getServerCertificates() {
            return null;
        }
    }
}
