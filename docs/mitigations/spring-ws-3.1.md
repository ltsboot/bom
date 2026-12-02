<!-- Copyright 2026 the ltsboot contributors. SPDX-License-Identifier: Apache-2.0 -->
# Mitigation: Spring Web Services 3.1.8

- **Status:** accepted by the maintainer 2026-12-02 (extended 2026-12-02 with CVE-2026-40994/-40995/-40996/-40997/-41000 from T-6.1.2/T-6.1.3; earlier sections accepted by the maintainer on 2026-11-22 ADR-013 §7 and extended on 2026-11-28 T-6.1.8 / T-6.1.9)
- **Applies to:** `org.springframework.ws:spring-ws-core`, `spring-ws-security`, `spring-ws-support`, and `spring-xml` 3.1.8, as managed by Boot 2.7.18 / `lts-dependencies` 2.7.18.1 (`spring-boot-starter-web-services`)
- **Decision record:** ADR-013 §7 (`state/triage/t61-dependency-fork-2026-11-22.md` §5), `state/triage/T-6.1.2-report.md`, `state/triage/t618-part-b.md`, `state/triage/t618-part-b.json`

## Why there is no default fix

Spring Web Services 3.1.8 is the final OSS 3.1.x release on Maven Central compatible with Spring Framework 5.3, Java 8, and `javax.*`.
Public OSS fixes ship in Spring WS 4.1.x / 5.0.x / `main` (requiring Spring Framework 6+/7+, Jakarta EE, and Java 17+). The WS-Addressing SSRF fix (`CVE-2026-40999` / `CVE-2026-59379`) is a large redesign of the message senders, so the project does not backport it (ADR-013 §7).

## Summary of advisories

| CVE | Sev | Module (3.1.8) | Precondition / verified 3.1.8 source location | Control |
|---|---|---|---|---|
| `CVE-2026-40999` | HIGH | `spring-ws-core` | Out-of-band WS-Addressing replies when `messageSenders` is configured on an addressing endpoint mapping (`AbstractAddressingEndpointMapping.java:87`, `AddressingEndpointInterceptor.java:140-151`) | Do not configure `messageSenders`; if required, wrap the sender with a destination allow-list, run WS-Security before addressing, and enforce egress firewalling |
| `CVE-2026-40998` | HIGH | `spring-xml` | `Jaxp13XPathTemplate` evaluated on untrusted `StreamSource` or `SAXSource` | Parse untrusted XML with a hardened `DocumentBuilderFactory` (`disallow-doctype-decl=true`) into a `DOMSource` first; set `-Djavax.xml.accessExternalDTD="" -Djavax.xml.accessExternalSchema=""` |
| `CVE-2026-40994` | HIGH | `spring-ws-security` | Opt-in (`Wss4jSecurityInterceptor` with `validationActions`): `Wss4jSecurityInterceptor.java:180, 681-684` defaults `bspCompliant` to `false` (despite setter Javadoc saying `true`), disabling WSS4J Basic Security Profile (BSP) enforcement on inbound validation | Explicitly call `interceptor.setBspCompliant(true)` on every `Wss4jSecurityInterceptor` bean |
| `CVE-2026-40995` | MEDIUM | `spring-ws-security` | Opt-in (`X509AuthenticationProvider` for WS-Security X.509 authentication): `X509AuthenticationProvider.java:97-107` returns an authenticated token from `X509UserCache` or `X509AuthoritiesPopulator` without checking `UserDetails` account status (`isEnabled`, `isAccountNonLocked`, etc.) | Subclass `X509AuthenticationProvider` overriding `authenticate(...)` to run `AccountStatusUserDetailsChecker.check((UserDetails) result.getPrincipal())` and rethrow `AccountStatusException` as a generic `BadCredentialsException` |
| `CVE-2026-40996` | MEDIUM | `spring-ws-security` | Opt-in (`Wss4jSecurityInterceptor` with inbound `Encrypt` validation action): `Wss4jSecurityInterceptor.java:187, 679` defaults `allowRSA15KeyTransportAlgorithm` to `true`, overriding WSS4J's `false` default and allowing RSA PKCS#1 v1.5 key transport | Explicitly call `interceptor.setAllowRSA15KeyTransportAlgorithm(false)` and require peers to use RSA-OAEP |
| `CVE-2026-40997` | MEDIUM | `spring-ws-security` | Opt-in (`SpringSecurityPasswordValidationCallbackHandler` / XWSS `SpringDigestPasswordValidationCallbackHandler` / `X509AuthenticationProvider`): `SpringSecurityUtils.java:42-58` throws account-status exceptions embedding `user.toString()`, which `AbstractWsSecurityInterceptor.java:283-295` returns in SOAP fault strings | Override `handleUsernameToken` to catch `AccountStatusException` and leave password unset, configure an `exceptionResolver` returning a generic fault string (see `CVE-2026-59370`), and use the `X509AuthenticationProvider` subclass from `CVE-2026-40995` |
| `CVE-2026-41000` | LOW | `spring-ws-security` | Opt-in (`Wss4jSecurityInterceptor` validating Nonce/Timestamp/SAML OneTimeUse): `Wss4jSecurityInterceptor.java:659-689` (`initializeValidationRequestData`) never wires WSS4J `ReplayCache` instances into `RequestData` (replay caching remains opt-in even upstream) | Subclass `Wss4jSecurityInterceptor` overriding `initializeValidationRequestData(MessageContext)` to wire WSS4J `ReplayCache` instances (shared cache for clusters); keep `timestampStrict=true` and a short `validationTimeToLive` |
| `CVE-2026-59349` | MEDIUM | `spring-ws-core` | Applies to every HTTP SOAP/POX endpoint: `SaajSoapMessageFactory.java:176-182`, `AxiomSoapMessageFactory.java:213`, `DomPoxMessageFactory.java:107` parse the full `InputStream` with no `maxMessageSize` bound | Cap request body size before Spring WS (reverse proxy/API gateway and/or servlet `Filter` rejecting oversized `Content-Length` and wrapping `InputStream` with a counting limit); call only trusted servers from clients |
| `CVE-2026-59350` | MEDIUM | `spring-ws-core` | Opt-in (`messageSenders` on `AbstractAddressingEndpointMapping`): `AddressingEndpointInterceptor.java:95-115, 140-151` sends out-of-band replies via `sendOutOfBand()` before outer response interceptors (such as `Wss4jSecurityInterceptor`) execute | Do not configure `messageSenders`; if out-of-band replies are required, apply response-side WS-Security inside a custom `WebServiceMessageSender` wrapper rather than relying on a mapping-level interceptor |
| `CVE-2026-59379` | MEDIUM | `spring-ws-core` | Opt-in (`messageSenders` on `AbstractAddressingEndpointMapping`): `AddressingEndpointInterceptor.java:140-151` sends to `replyEpr.getAddress()` with no destination policy (`DestinationPolicy` / `HttpDestinationDescriptor` do not exist in 3.1.8) | Same control as `CVE-2026-40999`: do not configure `messageSenders`; otherwise enforce a strict scheme/host/port/IP allow-list in a `WebServiceMessageSender` wrapper and restrict outbound network egress |
| `CVE-2026-59352` | MEDIUM | `spring-ws-security` | Opt-in (`Wss4jSecurityInterceptor` with `enableRevocation=true`): `Wss4jSecurityInterceptor.java:728, 782-786` `verifyCertificateTrust()` validates only `results.get(0)` of `WSConstants.SIGN`, skipping revocation/trust checks on additional signatures | Subclass `Wss4jSecurityInterceptor` overriding `verifyCertificateTrust(WSHandlerResult)` to validate every `WSConstants.SIGN` result (or reject messages carrying more than one signature) |
| `CVE-2026-59370` | MEDIUM | `spring-ws-security` | Applies to any inbound WS-Security interceptor: `AbstractWsSecurityInterceptor.java:283-294` `handleValidationException()` echoes `ex.getMessage()` verbatim as the SOAP fault string (`:294`) (related disclosure class to `CVE-2026-40997`) | Configure a custom `exceptionResolver` or subclass the interceptor overriding `handleValidationException(...)` to log details server-side and emit a fixed fault string (`"Security processing failed"`) |
| `CVE-2026-59371` | MEDIUM | `spring-ws-core` | Opt-in (client `PayloadValidatingInterceptor` with `validateResponse=true` registered after `Wss4jSecurityInterceptor`): `AbstractValidatingInterceptor.java:216-232, 245-250` `handleResponseValidationErrors()` logs and returns `false` without throwing, short-circuiting remaining response interceptors while returning the response | Unset `validateResponse`, declare the validating interceptor **before** `Wss4jSecurityInterceptor` (client `handleResponse` runs in reverse order), or subclass `PayloadValidatingInterceptor` overriding `handleResponseValidationErrors(...)` to throw `WebServiceValidationException` |
| `CVE-2026-59351` | MEDIUM | `spring-ws-support` | Opt-in (`MailMessageSender` request/response): `MailSenderConnection.java:205, 214` correlates replies solely by `HeaderTerm("In-Reply-To", requestMessage.getMessageID())` using JavaMail's predictable default `Message-ID` | Avoid the mail transport for request/response; if required, use a dedicated mailbox accepting delivery strictly from the authenticated trusted server (sender ACLs / SPF+DKIM) and require WS-Security response signing |
| `CVE-2026-59353` | MEDIUM | `spring-ws-support` | Opt-in (`XmppMessageSender` request/response): `XmppSenderConnection.java:167-171` filters replies only by `StanzaTypeFilter(Message)` AND `ThreadFilter(thread)` with no `FromMatchesFilter` on the addressed JID | Avoid the XMPP transport for request/response; if required, use a dedicated XMPP account on a trusted non-federated server with message carbons/archives disabled and require WS-Security response signing |

## CVE-2026-40999 & CVE-2026-59379: SSRF through WS-Addressing ReplyTo/FaultTo

Spring WS sends out-of-band replies only when you configure **message senders on a WS-Addressing endpoint mapping**
(for example `AnnotationActionEndpointMapping.setMessageSender(s)`). The default is none. Boot does not configure WS-Addressing.

In 3.1.8, `AddressingEndpointInterceptor.java:140-151` invokes any matching `WebServiceMessageSender` for `replyEpr.getAddress()` with no destination checks at all (`DestinationPolicy` / `HttpDestinationDescriptor` do not exist in 3.1.8), so both `CVE-2026-40999` and `CVE-2026-59379` share the same precondition and mitigation:

- Do not set `messageSenders` on addressing endpoint mappings, unless asynchronous replies are a requirement.
- If they are, wrap the sender so that it connects only to an explicit allow-list of schemes, hosts, and ports (and disables automatic HTTP redirects / rejects private or link-local resolved IPs):

  ```java
  class AllowListMessageSender implements WebServiceMessageSender {
      private final WebServiceMessageSender delegate;
      private final Set<String> hosts;
      AllowListMessageSender(WebServiceMessageSender delegate, Set<String> hosts) {
          this.delegate = delegate;
          this.hosts = hosts;
      }
      public boolean supports(URI uri) {
          return "https".equalsIgnoreCase(uri.getScheme())
                  && uri.getHost() != null
                  && hosts.contains(uri.getHost())
                  && delegate.supports(uri);
      }
      public WebServiceConnection createConnection(URI uri) throws IOException {
          if (!supports(uri)) {
              throw new IOException("Destination not allowed: " + uri);
          }
          return delegate.createConnection(uri);
      }
  }
  ```
- Put WS-Security interceptors before the addressing interceptor, so that unauthenticated requests cannot trigger fault delivery.
- Restrict outbound network egress of the service.

## CVE-2026-59350: WS-Addressing out-of-band replies bypass response-side WS-Security

When `messageSenders` are configured on an `AbstractAddressingEndpointMapping`, `AddressingEndpointInterceptor.handleResponseOrFault()` (`AddressingEndpointInterceptor.java:95-115`) calls `sendOutOfBand()` (`:112, :140-151`) inside its own `handleResponse`, transmitting `messageContext.getResponse()` before outer interceptors' `handleResponse` callbacks (such as `Wss4jSecurityInterceptor`) execute.

- **Primary control:** Do not configure `messageSenders` on addressing endpoint mappings (eliminates `CVE-2026-40999`, `CVE-2026-59379`, and `CVE-2026-59350` together).
- **If out-of-band replies are required:** Do not rely on a mapping-level `Wss4jSecurityInterceptor` to sign or encrypt out-of-band replies. Wrap the configured `WebServiceMessageSender` so its `WebServiceConnection.send(WebServiceMessage)` applies response-side WS-Security (for example via a dedicated `Wss4jSecurityInterceptor` or WSS4J outbound handler) before delegating to the underlying transport connection.

## CVE-2026-40998: XXE in `Jaxp13XPathTemplate` with StreamSource/SAXSource

The issue applies only if your code evaluates `Jaxp13XPathTemplate` on a `StreamSource` or `SAXSource` that contains untrusted XML.

- First parse untrusted XML into a DOM with a hardened factory, then evaluate on a `DOMSource`:

  ```java
  DocumentBuilderFactory factory = DocumentBuilderFactoryUtils.newInstance(); // org.springframework.xml
  factory.setNamespaceAware(true);
  factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  Document document = factory.newDocumentBuilder().parse(new InputSource(untrustedStream));
  template.evaluateAsString(expression, new DOMSource(document));
  ```
- Defence in depth for the JDK parser: start the JVM with `-Djavax.xml.accessExternalDTD="" -Djavax.xml.accessExternalSchema=""`.

## CVE-2026-59349: Unbounded memory consumption via oversized incoming SOAP/POX messages

`SaajSoapMessageFactory.java:176-182`, `AxiomSoapMessageFactory.java:213`, and `DomPoxMessageFactory.java:107` read and parse the entire incoming `InputStream` without any `maxMessageSize` limit. This affects every HTTP SOAP/POX endpoint.

- Enforce a hard request body size ceiling at the reverse proxy or API gateway (for example NGINX `client_max_body_size 1m;`) in front of the service.
- Also enforce a size limit inside the servlet container before Spring WS parses the body by registering a high-precedence servlet `Filter` on the WS endpoint URL pattern (for example `/ws/*`) that rejects oversized `Content-Length` headers and wraps chunked requests in a counting `ServletInputStream`:

  ```java
  public class BoundedBodySizeFilter extends OncePerRequestFilter {
      private final long maxBytes;

      public BoundedBodySizeFilter(long maxBytes) {
          this.maxBytes = maxBytes;
      }

      @Override
      protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
              throws ServletException, IOException {
          if (req.getContentLengthLong() > maxBytes) {
              res.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, "Message exceeds maximum allowed size");
              return;
          }
          try {
              chain.doFilter(new BoundedRequestWrapper(req, maxBytes), res);
          } catch (PayloadTooLargeException ex) {
              if (!res.isCommitted()) {
                  res.sendError(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE, "Message exceeds maximum allowed size");
              }
          }
      }

      static final class PayloadTooLargeException extends IOException { }

      static final class BoundedRequestWrapper extends HttpServletRequestWrapper {
          private final long maxBytes;
          BoundedRequestWrapper(HttpServletRequest request, long maxBytes) {
              super(request);
              this.maxBytes = maxBytes;
          }
          @Override
          public ServletInputStream getInputStream() throws IOException {
              ServletInputStream delegate = super.getInputStream();
              return new ServletInputStream() {
                  private long read;
                  private void count(long n) throws IOException {
                      if (n > 0 && (read += n) > maxBytes) {
                          throw new PayloadTooLargeException();
                      }
                  }
                  @Override public int read() throws IOException {
                      int b = delegate.read();
                      if (b != -1) count(1);
                      return b;
                  }
                  @Override public int read(byte[] b, int off, int len) throws IOException {
                      int n = delegate.read(b, off, len);
                      count(n);
                      return n;
                  }
                  @Override public boolean isFinished() { return delegate.isFinished(); }
                  @Override public boolean isReady() { return delegate.isReady(); }
                  @Override public void setReadListener(ReadListener l) { delegate.setReadListener(l); }
              };
          }
      }
  }
  ```
- For outbound `WebServiceTemplate` clients, connect only to trusted endpoints (or enforce a maximum response body size in the HTTP client/message sender).

## CVE-2026-59352: Certificate revocation check bypassed with multiple XML signatures

In `Wss4jSecurityInterceptor.java:728, 782-786`, `verifyCertificateTrust(WSHandlerResult)` inspects only `results.get(0)` of the `WSConstants.SIGN` action results. When `enableRevocation=true` and an inbound SOAP message contains multiple XML signatures, certificates after the first signature skip trust and revocation validation.

Subclass `Wss4jSecurityInterceptor` and override the protected `verifyCertificateTrust(WSHandlerResult)` method to validate every `WSConstants.SIGN` result (or reject multi-signature messages outright):

```java
public class AllSignaturesTrustWss4jSecurityInterceptor extends Wss4jSecurityInterceptor {
    @Override
    protected void verifyCertificateTrust(WSHandlerResult verificationResult) throws WSSecurityException {
        List<WSSecurityEngineResult> signResults =
                verificationResult.getActionResults().get(WSConstants.SIGN);
        if (signResults == null || signResults.isEmpty()) {
            return;
        }
        // Strict alternative: reject messages with more than one signature:
        // if (signResults.size() > 1) throw new WSSecurityException(WSSecurityException.ErrorCode.FAILED_CHECK);
        for (WSSecurityEngineResult signResult : signResults) {
            List<WSSecurityEngineResult> singleList = Collections.singletonList(signResult);
            WSHandlerResult single = new WSHandlerResult(
                    verificationResult.getActor(),
                    singleList,
                    Collections.singletonMap(WSConstants.SIGN, singleList));
            super.verifyCertificateTrust(single);
        }
    }
}
```

## CVE-2026-59370: WS-Security validation faults disclose failure details

In `AbstractWsSecurityInterceptor.java:283-294`, `handleValidationException(...)` places `ex.getMessage()` directly into the returned SOAP client/sender fault string (`:294`), leaking internal validation reasons (related to `CVE-2026-40997`).

Configure a custom `EndpointExceptionResolver` via `setExceptionResolver(...)`, or subclass your WS-Security interceptor and override `handleValidationException(...)` to log the underlying exception server-side and return a fixed generic fault string:

```java
public class GenericFaultWss4jSecurityInterceptor extends Wss4jSecurityInterceptor {
    @Override
    protected boolean handleValidationException(
            WsSecurityValidationException ex, MessageContext messageContext) {
        logger.warn("Could not validate request", ex);
        if (messageContext.getResponse() instanceof SoapMessage) {
            SoapBody body = ((SoapMessage) messageContext.getResponse()).getSoapBody();
            body.addClientOrSenderFault("Security processing failed", Locale.ENGLISH);
        }
        return false;
    }
}
```

## CVE-2026-59371: Client-side schema validation short-circuits WS-Security response verification

In `AbstractValidatingInterceptor.java:216-232, 245-250`, when `validateResponse=true` on a client `PayloadValidatingInterceptor`, schema validation failures call `handleResponseValidationErrors(...)`, which logs the errors and returns `false` without throwing. Returning `false` stops subsequent client interceptors' `handleResponse(...)` callbacks — including `Wss4jSecurityInterceptor` — while returning the unverified response to the caller.

- **Option 1 (throw on invalid response):** Subclass `PayloadValidatingInterceptor` and override `handleResponseValidationErrors(...)` to throw `WebServiceValidationException`:

  ```java
  public class StrictPayloadValidatingInterceptor extends PayloadValidatingInterceptor {
      @Override
      protected boolean handleResponseValidationErrors(
              MessageContext messageContext, SAXParseException[] errors) {
          throw new WebServiceValidationException(errors);
      }
  }
  ```
- **Option 2 (ordering / disable):** Client interceptors execute `handleResponse(...)` in **reverse** registration order. Declare `PayloadValidatingInterceptor` **before** `Wss4jSecurityInterceptor` in `WebServiceTemplate.setInterceptors(...)` so `Wss4jSecurityInterceptor.handleResponse(...)` runs first, or leave `validateResponse=false` (the default).

## CVE-2026-59351 & CVE-2026-59353: Forged responses over Mail and XMPP client transports

- **Mail transport (`CVE-2026-59351`):** `MailSenderConnection.java:205, 214` correlates responses solely by `HeaderTerm("In-Reply-To", requestMessage.getMessageID())`, using JavaMail's predictable default `Message-ID`. Avoid `MailMessageSender` for request/response exchanges; if required, use a dedicated store mailbox that accepts delivery exclusively from the trusted server (enforced by SMTP authentication, sender ACLs, and SPF/DKIM) and require WS-Security signatures on all SOAP responses.
- **XMPP transport (`CVE-2026-59353`):** `XmppSenderConnection.java:167-171` matches replies using only `StanzaTypeFilter(Message)` AND `ThreadFilter(thread)` without a `FromMatchesFilter` for the addressed JID. Avoid `XmppMessageSender` for request/response exchanges; if required, use a dedicated XMPP account on a trusted non-federated server with message carbons and archiving disabled, restrict stanza senders via server policy, and require WS-Security signatures on all SOAP responses.

## CVE-2026-40994: BSP enforcement disabled by default in `Wss4jSecurityInterceptor`

In `spring-ws-security` 3.1.8, `Wss4jSecurityInterceptor.java:180` declares `private boolean bspCompliant;` (default `false`), even though the setter Javadoc at `:537` states the default is `true`. In `initializeValidationRequestData` (`:681-684`), `requestData.setDisableBSPEnforcement(!bspCompliant)` and `getBSPEnforcer().setDisableBSPRules(!bspCompliant)` therefore disable WSS4J Basic Security Profile (BSP) 1.1 compliance rules on inbound WS-Security validation unless configured explicitly. (Fixed upstream in OSS 4.1.4 / 5.0.2, commit `9f1cea1d6fa1`.)

Spring Boot does not auto-configure `spring-ws-security`; this applies only to applications that register a `Wss4jSecurityInterceptor` with `validationActions`.

- **Control:** Call `setBspCompliant(true)` explicitly when configuring every `Wss4jSecurityInterceptor` bean:

  ```java
  Wss4jSecurityInterceptor interceptor = new Wss4jSecurityInterceptor();
  interceptor.setValidationActions("Timestamp Signature Encrypt");
  interceptor.setBspCompliant(true);
  interceptor.setAllowRSA15KeyTransportAlgorithm(false); // also mitigates CVE-2026-40996
  ```
- **Interop note:** Calling `setBspCompliant(true)` also sets WSS4J's outbound `IS_BSP_COMPLIANT` handler option, matching the fixed upstream behavior. Peers sending non-BSP-compliant SOAP security headers will be rejected; leave `bspCompliant=false` only as a scoped, documented exception for a specific legacy peer.

## CVE-2026-40995: `X509AuthenticationProvider` skips `UserDetails` account-status checks

In `spring-ws-security` 3.1.8, `X509AuthenticationProvider.authenticate(...)` (`X509AuthenticationProvider.java:97-107`) loads `UserDetails` from `X509UserCache` or `X509AuthoritiesPopulator` and constructs an authenticated `X509AuthenticationToken` without checking `isEnabled()`, `isAccountNonLocked()`, `isAccountNonExpired()`, or `isCredentialsNonExpired()`. Disabled, locked, or expired accounts can continue authenticating with a valid X.509 client certificate. (Fixed upstream in OSS 4.1.4 / 5.0.2, commit `e5dc311359e1`.)

This applies only to applications authenticating WS-Security X.509 certificates through `org.springframework.ws.soap.security.x509.X509AuthenticationProvider` (for example via `SpringSecurityCertificateValidationCallbackHandler`).

- **Control:** Subclass `X509AuthenticationProvider` to enforce `AccountStatusUserDetailsChecker` on both cached and freshly populated `UserDetails`, mapping any `AccountStatusException` to a generic `BadCredentialsException` (which also prevents account-status disclosure under `CVE-2026-40997`):

  ```java
  public class AccountCheckingX509AuthenticationProvider extends X509AuthenticationProvider {
      private final UserDetailsChecker accountChecker = new AccountStatusUserDetailsChecker();

      @Override
      public Authentication authenticate(Authentication authentication) throws AuthenticationException {
          Authentication result = super.authenticate(authentication);
          if (result != null && result.getPrincipal() instanceof UserDetails) {
              try {
                  this.accountChecker.check((UserDetails) result.getPrincipal());
              } catch (AccountStatusException ex) {
                  throw new BadCredentialsException("Bad credentials");
              }
          }
          return result;
      }
  }
  ```

## CVE-2026-40996: RSA PKCS#1 v1.5 key transport allowed by default for inbound WS-Security

In `spring-ws-security` 3.1.8, `Wss4jSecurityInterceptor.java:187` sets `private boolean allowRSA15KeyTransportAlgorithm = true;` and passes it to WSS4J `RequestData` at `:679`, overriding WSS4J's safer default (`false`). Services using an inbound `Encrypt` validation action therefore accept `rsa-1_5` `EncryptedKey` transport, exposing them to Bleichenbacher-style padding oracle attacks. (Fixed upstream in OSS 4.1.4 / 5.0.2, commit `abab9992d15d`.)

- **Control:** Explicitly disable RSA PKCS#1 v1.5 key transport on every `Wss4jSecurityInterceptor`:

  ```java
  interceptor.setAllowRSA15KeyTransportAlgorithm(false);
  ```
- **Interop note:** Clients encrypting SOAP messages with `rsa-1_5` must switch to RSA-OAEP (`http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` or `rsa-oaep`).

## CVE-2026-40997: WS-Security authentication failures leak account lifecycle state

In `spring-ws-security` 3.1.8, `SpringSecurityUtils.checkUserValidity(UserDetails)` (`support/SpringSecurityUtils.java:42-58`) throws `LockedException`, `DisabledException`, `AccountExpiredException`, or `CredentialsExpiredException` with messages embedding `user.toString()`. Both WSS4J `SpringSecurityPasswordValidationCallbackHandler.java:77-81` and XWSS `SpringDigestPasswordValidationCallbackHandler.java:94` invoke `checkUserValidity(user)` before returning the password, and without a custom `exceptionResolver`, `AbstractWsSecurityInterceptor.java:283-295` copies `ex.getMessage()` verbatim into the SOAP fault string — enabling remote username enumeration and account-state disclosure. (Fixed upstream in OSS 4.1.4 / 5.0.2, commit `5051fae1a836`.)

- **Controls:**
  1. Subclass `SpringSecurityPasswordValidationCallbackHandler` and override the protected `handleUsernameToken(WSPasswordCallback)` method to check account status with `AccountStatusUserDetailsChecker`, catching `AccountStatusException` and leaving the callback password unset so WSS4J produces a uniform authentication failure:

     ```java
     public class SafePasswordValidationCallbackHandler extends SpringSecurityPasswordValidationCallbackHandler {
         private final UserDetailsChecker accountChecker = new AccountStatusUserDetailsChecker();

         @Override
         protected void handleUsernameToken(WSPasswordCallback callback) throws IOException {
             UserDetails user = loadUserDetails(callback.getIdentifier());
             if (user == null) {
                 return;
             }
             try {
                 this.accountChecker.check(user);
             } catch (AccountStatusException ex) {
                 return; // leave password unset -> generic WSS4J auth failure
             }
             callback.setPassword(user.getPassword());
         }
     }
     ```
     *(Apply the same pattern to `SpringDigestPasswordValidationCallbackHandler` if you use XWSS.)*
  2. Configure an `exceptionResolver` (or subclass `Wss4jSecurityInterceptor#handleValidationException`, as shown under `CVE-2026-59370`) so all `AuthenticationException` and `WsSecurityValidationException` failures return one generic fault string.
  3. For X.509 authentication, use `AccountCheckingX509AuthenticationProvider` from `CVE-2026-40995`.

## CVE-2026-41000: WSS4J validation replay cache not wired in `Wss4jSecurityInterceptor`

In `spring-ws-security` 3.1.8, `Wss4jSecurityInterceptor.initializeValidationRequestData(MessageContext)` (`Wss4jSecurityInterceptor.java:659-689`) never attaches a WSS4J `ReplayCache` for UsernameToken nonces, timestamps, or SAML OneTimeUse assertions, and 3.1.8 exposes no setter to configure one. Services expecting replay rejection on validated messages do not reject replayed requests within the timestamp TTL window. (Fixed upstream in OSS 4.1.4 / 5.0.2, commit `bf3d30a909cd`; note that replay caching remains opt-in even upstream.)

- **Control:** Subclass `Wss4jSecurityInterceptor` and override the protected `initializeValidationRequestData(MessageContext)` method to wire a WSS4J `org.apache.wss4j.common.cache.ReplayCache` into the `RequestData` (use WSS4J's in-memory cache for a single node, or a custom `ReplayCache` backed by a shared/distributed cache such as Redis or Hazelcast for multi-node deployments). Keep `setTimestampStrict(true)` and configure a short `validationTimeToLive`:

  ```java
  public class ReplayProtectedWss4jSecurityInterceptor extends Wss4jSecurityInterceptor {
      private final ReplayCache nonceCache;
      private final ReplayCache timestampCache;
      private final ReplayCache samlOneTimeUseCache;

      public ReplayProtectedWss4jSecurityInterceptor(
              ReplayCache nonceCache, ReplayCache timestampCache, ReplayCache samlOneTimeUseCache) {
          this.nonceCache = nonceCache;
          this.timestampCache = timestampCache;
          this.samlOneTimeUseCache = samlOneTimeUseCache;
      }

      @Override
      protected RequestData initializeValidationRequestData(MessageContext messageContext) {
          RequestData requestData = super.initializeValidationRequestData(messageContext);
          requestData.setNonceReplayCache(this.nonceCache);
          requestData.setTimestampReplayCache(this.timestampCache);
          requestData.setSamlOneTimeUseReplayCache(this.samlOneTimeUseCache);
          return requestData;
      }
  }
  ```

## Detection

- Search application code and XML configuration for affected components:
  `grep -rnE "setMessageSender|setMessageSenders|Jaxp13XPathTemplate|SaajSoapMessageFactory|AxiomSoapMessageFactory|DomPoxMessageFactory|Wss4jSecurityInterceptor|X509AuthenticationProvider|SpringSecurityPasswordValidationCallbackHandler|SpringDigestPasswordValidationCallbackHandler|setBspCompliant|setAllowRSA15KeyTransportAlgorithm|PayloadValidatingInterceptor|validateResponse|MailMessageSender|XmppMessageSender" src`
- Scanners keep reporting these CVEs on Spring WS 3.1.8. That is expected.
