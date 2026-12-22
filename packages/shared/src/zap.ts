import { z } from 'zod';

export const zapSessionSchema = z.object({
  messages: z.number().int().nonnegative(),
  pendingPassive: z.number().int().nonnegative(),
  busy: z.boolean(),
  ready: z.boolean(),
});
export type ZapSession = z.infer<typeof zapSessionSchema>;

const ruleId = z.string().regex(/^\d{1,10}$/);
const alertRef = z.string().regex(/^\d{1,10}(?:-\d{1,6})?$/);
export const zapEvidenceHeaders = ['cache-control', 'pragma', 'expires', 'age', 'content-security-policy', 'content-security-policy-report-only', 'x-frame-options', 'x-content-type-options', 'access-control-allow-origin', 'access-control-allow-credentials', 'strict-transport-security', 'content-type', 'set-cookie', 'server', 'x-powered-by', 'location', 'referrer-policy', 'x-aspnet-version', 'x-backend-server', 'x-chromelogger-data', 'x-debug-token'] as const;
export const zapObservationSchema = z.object({
  targetUrl: z.string().max(512).regex(/^https?:\/\/[A-Za-z0-9.:-]+(?:\/[-A-Za-z0-9._~/]*)?$/),
  alertRefs: z.array(alertRef).max(20),
  evidenceHeaders: z.array(z.enum(zapEvidenceHeaders)).max(zapEvidenceHeaders.length),
  evidencePresent: z.boolean(),
});
export type ZapObservation = z.infer<typeof zapObservationSchema>;

export const zapDetailsSchema = z.object({
  ruleId,
  title: z.string(),
  description: z.string(),
  impact: z.string(),
  remediation: z.string(),
  documentationUrl: z.string().regex(/^https:\/\/www\.zaproxy\.org\/docs\/alerts\/\d{1,10}\/$/),
  targetUrl: z.string().nullable(),
  alertRefs: z.array(alertRef),
  evidenceHeaders: z.array(z.enum(zapEvidenceHeaders)),
  evidencePresent: z.boolean().nullable(),
});
export type ZapDetails = z.infer<typeof zapDetailsSchema>;

type Rule = [title: string, description: string, impact: string, remediation: string];
// Review-oriented summaries for the enabled passive rules in ZAP 2.17.1 and
// the approved reflected-XSS rule. These are static guidance, not scan evidence.
const rules: Record<string, Rule> = {
  '2': ['Private IP disclosure', 'An internal network address was reported in a response.', 'Internal addressing may reveal infrastructure details.', 'Review where the address originates and remove unnecessary internal information from public responses.'],
  '3': ['Session identifier in URL', 'A URL appears to carry a session identifier.', 'URLs can be retained in browser history, logs and referrers.', 'Use secure session cookies and avoid putting session identifiers in URLs. Rotate exposed session identifiers if confirmed.'],
  '10003': ['Potentially vulnerable JavaScript library', 'ZAP identified a library associated with known vulnerabilities.', 'Affected client-side code may be exploitable depending on use.', 'Identify the exact library and version with the dependency scanner, review advisories and upgrade to a supported patched version.'],
  '10009': ['In-page technology disclosure', 'A page includes a software or framework banner.', 'Technology details can help fingerprint the application.', 'Remove unnecessary public version and framework banners.'],
  '10010': ['Cookie missing HttpOnly protection', 'A cookie was reported without HttpOnly.', 'Scripts may read cookies accessible to JavaScript.', 'Set HttpOnly on server-managed session cookies; review whether the cookie genuinely needs client-side JavaScript access.'],
  '10011': ['Cookie missing Secure protection', 'A cookie was reported without Secure.', 'A browser may transmit the cookie over an unencrypted connection.', 'Set Secure on HTTPS cookies and ensure all application traffic uses HTTPS.'],
  '10015': ['Review Cache-Control directives', 'The response caching policy may permit storage in browsers or shared caches.', 'Sensitive or personalised responses could persist or be served to other users. Public static assets may intentionally be cached.', 'Review the response sensitivity. Use private/no-store policies for sensitive content and deliberate cache policies for public assets.'],
  '10017': ['Cross-origin JavaScript inclusion', 'The page loads scripts from another origin.', 'A compromised third-party script can act with the privileges of the hosting page.', 'Review each script origin, restrict it through CSP, pin trusted versions and use integrity checks where supported.'],
  '10019': ['Missing Content-Type header', 'The response did not declare its media type.', 'Browsers may interpret the response in an unexpected content context.', 'Set the correct Content-Type for each response and use nosniff where appropriate.'],
  '10020': ['Anti-clickjacking header configuration', 'The rule detected missing or invalid framing protection.', 'An attacker may embed pages in a deceptive frame to induce unintended clicks.', 'Configure an appropriate Content-Security-Policy frame-ancestors directive, and X-Frame-Options where compatible; verify any intended embedding.'],
  '10021': ['Missing X-Content-Type-Options header', 'The response lacks the expected MIME-sniffing protection.', 'A browser may interpret a resource differently from its declared media type.', 'Return X-Content-Type-Options: nosniff and ensure response Content-Type values are accurate.'],
  '10023': ['Debug error information disclosure', 'An error response may expose diagnostic details.', 'Error details can leak implementation or configuration information.', 'Show generic error responses to users, disable verbose production error pages and keep detailed diagnostics in protected logs.'],
  '10024': ['Sensitive information in URL', 'ZAP reported a URL that may include sensitive information.', 'URLs may be recorded or forwarded by clients and infrastructure.', 'Review URL construction and remove sensitive values from paths and queries. Use protected request bodies or cookies where appropriate.'],
  '10025': ['Sensitive information in referrer', 'A referrer may expose sensitive URL content.', 'The information may be transmitted to another service or logged.', 'Remove sensitive URL data and configure a suitable Referrer-Policy.'],
  '10027': ['Suspicious HTML comments', 'Comments in the response may contain sensitive implementation details.', 'Public comments can reveal internal information.', 'Review generated markup and remove unnecessary diagnostic or sensitive comments from production output.'],
  '10028': ['External redirect', 'A response redirects to a different origin.', 'Unvalidated redirects can support deceptive navigation.', 'Validate permitted redirect destinations and restrict user-controlled redirect targets. Confirm intended external navigation.'],
  '10029': ['Potential cookie manipulation', 'ZAP reported a potentially controllable cookie value.', 'Trusting attacker-controlled cookie data may affect application behaviour.', 'Verify cookie origin and integrity, validate server-side and avoid using unsigned cookie values for authorization decisions.'],
  '10030': ['Potentially user-controlled charset', 'Character encoding may be influenced by input.', 'Unexpected encodings can affect parsing and output safety.', 'Use a consistent fixed UTF-8 encoding and validate any user-controlled encoding parameters.'],
  '10031': ['Potentially controllable HTML attribute', 'Input may be reflected in an HTML attribute.', 'Unsafe reflection could lead to script execution in a browser.', 'Use framework-safe attribute binding and context-appropriate escaping; manually verify whether the reflection is exploitable.'],
  '10032': ['ViewState exposure', 'A response contains a ViewState field.', 'Unprotected state may expose or accept tampered data.', 'Review the framework ViewState configuration, integrity protection and whether sensitive state is exposed.'],
  '10033': ['Directory listing', 'The page appears to list files in a directory.', 'Unintended file listings may expose resources or metadata.', 'Disable directory indexing where it is unnecessary and restrict access to sensitive files.'],
  '10034': ['Possible Heartbleed indicator', 'ZAP identified an indicator associated with vulnerable OpenSSL versions.', 'An affected TLS implementation could disclose memory contents.', 'Confirm the actual TLS termination software and patch level with the operator; upgrade affected OpenSSL versions if confirmed.'],
  '10035': ['Strict-Transport-Security configuration', 'The response has a missing or questionable HSTS configuration.', 'Browsers may be less protected against subsequent insecure connections.', 'Review HTTPS-only readiness and configure a suitable Strict-Transport-Security policy for the domain.'],
  '10036': ['Server header information disclosure', 'The Server response header exposes server information.', 'Software details may assist technology fingerprinting.', 'Minimize optional version details in the server or hosting configuration.'],
  '10037': ['X-Powered-By information disclosure', 'A response exposes technology information in X-Powered-By.', 'Attackers may use the information to identify software.', 'Disable unnecessary framework or server identification headers.'],
  '10038': ['Content Security Policy header configuration', 'ZAP reported missing, obsolete or report-only CSP enforcement.', 'Browsers have fewer restrictions on unexpected scripts, frames or other content.', 'Define an enforcing Content-Security-Policy suited to the application, using explicit trusted origins and nonces or hashes where needed; test legitimate resources.'],
  '10039': ['Backend server header disclosure', 'A response may expose backend identity in a header.', 'Internal host information can help map infrastructure.', 'Remove unnecessary backend-identifying headers from public responses.'],
  '10040': ['Mixed content on HTTPS page', 'A secure page references resources using an insecure scheme.', 'Insecure resources may be modified in transit or blocked by browsers.', 'Load dependencies and assets over HTTPS and remove insecure resource URLs.'],
  '10041': ['Insecure form origin', 'A form transfers data from HTTP to HTTPS.', 'The initial insecure page could be modified before submission.', 'Serve both the form and submission endpoint exclusively over HTTPS.'],
  '10042': ['Insecure form submission', 'A secure page contains a form targeting HTTP.', 'Submitted data may be exposed or modified in transit.', 'Use HTTPS for the form submission endpoint.'],
  '10043': ['Potentially controllable JavaScript event', 'Input appears in an event-handler context.', 'An unsafe event handler could enable script execution.', 'Avoid constructing inline event handlers from input; use safe event binding and contextual encoding.'],
  '10044': ['Large redirect response', 'A redirect response contains an unusually substantial body.', 'Response content might disclose data that the redirect was intended to conceal.', 'Avoid rendering protected content before redirects and verify access controls on the original request.'],
  '10050': ['Response served from cache', 'The response appears to have been returned from a cache.', 'Caching is usually intentional for public pages, but sensitive personalised content requires separate protection.', 'Verify that the resource is appropriate for caching; exclude sensitive and user-specific responses from shared caches.'],
  '10052': ['Browser logging header disclosure', 'A debugging header may disclose server-side logging information.', 'Diagnostic data can reveal application implementation details.', 'Disable production browser logging headers and keep diagnostics in protected logs.'],
  '10054': ['Cookie SameSite configuration', 'A cookie has a missing or potentially inappropriate SameSite setting.', 'Cross-site cookie transmission may increase CSRF exposure.', 'Choose an explicit SameSite policy compatible with session flows and use separate CSRF protections.'],
  '10055': ['Content Security Policy configuration', 'The rule identified a potentially weak or invalid CSP directive.', 'An overly permissive policy can reduce browser-side containment.', 'Inspect the exact directive and restrict origins and script execution while preserving required functionality.'],
  '10056': ['Debug token header disclosure', 'A diagnostic token header is present.', 'Debug identifiers may expose internal diagnostic information.', 'Disable production debug middleware and remove debug token headers.'],
  '10057': ['Potential username hash disclosure', 'The response may include a hash associated with a username.', 'Predictable identifiers or hashes can expose user information.', 'Verify that the value is sensitive and remove unnecessary user identifiers from public responses.'],
  '10061': ['ASP.NET version header disclosure', 'A response advertises ASP.NET version information.', 'Version metadata can help identify server technologies.', 'Disable unnecessary version headers in the framework or server configuration.'],
  '10062': ['Potential personal data disclosure', 'ZAP reported a pattern that may represent personal data.', 'Unnecessary exposure can create privacy or security concerns.', 'Review the match in the isolated lab, confirm sensitivity and enforce appropriate access controls and data minimization.'],
  '10096': ['Potential timestamp disclosure', 'ZAP identified a value matching a Unix timestamp pattern.', 'In some contexts timing information may reveal internal activity; ordinary timestamps are common and may be harmless.', 'Confirm the context of the match and remove it only if it reveals sensitive timing information.'],
  '10097': ['Potential hash disclosure', 'A response contains a value resembling a hash.', 'The value could expose a sensitive identifier or credential-derived data.', 'Review the original observation in the isolated lab and remove sensitive values; public integrity hashes may be expected.'],
  '10098': ['Cross-origin resource sharing configuration', 'ZAP flagged a potentially permissive cross-origin response policy.', 'Unexpected origins may be able to read responses that should be restricted.', 'Review the resource sensitivity and configure Access-Control-Allow-Origin with the intended trusted origins. Test credentialed and uncredentialed requests separately.'],
  '10105': ['Potential weak authentication method', 'ZAP detected an authentication mechanism requiring review.', 'Weak authentication may expose credentials or fail to protect sessions.', 'Review the authentication mechanism and transport security; use a supported secure method.'],
  '10108': ['Reverse tabnabbing', 'A link may allow the opened tab to access its opener.', 'An external page could replace the original tab with misleading content.', 'Use rel=noopener for affected new-tab links, and review external navigation behaviour.'],
  '10109': ['Modern web application detected', 'Page behaviour suggests use of a modern client-side web application framework.', 'This informational observation indicates that a simple single-response test may have limited application coverage.', 'No specific security repair is indicated. Review coverage using an authorized test environment if necessary.'],
  '10111': ['Authentication request identified', 'ZAP recognized a possible authentication request.', 'This is an informational observation about authentication coverage.', 'Review login flows and ensure access control is enforced on protected resources.'],
  '10112': ['Session management response identified', 'ZAP recognized a possible session management response.', 'This is an informational observation about session handling.', 'Review the session lifecycle and cookie policy in the authorized test environment.'],
  '10113': ['Verification request identified', 'ZAP recognized a possible authentication verification request.', 'This is an informational observation useful for assessing authenticated coverage.', 'Confirm the intended authentication verification behaviour.'],
  '10115': ['Potentially malicious script origin', 'A script origin was flagged by the scanner.', 'External script execution may compromise browser-side application integrity.', 'Confirm the script source and remove or replace untrusted dependencies.'],
  '10116': ['ZAP version review', 'The scanner reported that its own version may be outdated.', 'Scanner coverage may be affected by the installed version.', 'Review the approved ZAP and add-on versions; this is a scanner maintenance observation.'],
  '10202': ['Potential missing anti-CSRF protection', 'A form does not show the expected anti-CSRF token pattern.', 'State-changing actions may be vulnerable if other CSRF protections are absent.', 'Verify state-changing requests and apply appropriate CSRF tokens, origin checks and session cookie protections.'],
  '20020': ['Potentially vulnerable server technology version', 'ZAP identified a technology version associated with known vulnerabilities.', 'Exploitability depends on the deployed version, configuration and reachable functionality.', 'Confirm the exact deployment version and applicable advisories, then patch or mitigate confirmed affected components.'],
  '40012': ['Reflected cross-site scripting (XSS)', 'The restricted active rule reported input reflection associated with possible script execution.', 'Successful exploitation could allow code to run in a visitor’s browser under the application origin.', 'Review the reflected parameter and output context; use context-specific encoding, framework-safe rendering and input validation. Retest in the approved environment.'],
  '50001': ['Script-based passive observation', 'A passive scanner script reported an observation.', 'The impact depends on the specific approved script and observation.', 'Review the rule reference and script documentation before assigning a remediation.'],
  '50003': ['Passive scanner statistics observation', 'ZAP reported scanner-related statistics.', 'This may describe analysis coverage rather than an application defect.', 'Review scanner status and test coverage; no application change is implied by statistics alone.'],
  '90001': ['Potential insecure JSF ViewState', 'ZAP identified a possibly insecure JSF state configuration.', 'Unprotected state can expose or accept tampered data.', 'Review JSF ViewState encryption and integrity settings and update the framework as necessary.'],
  '90002': ['Java serialization object detected', 'A response appears to contain serialized Java data.', 'Unsafe deserialization or exposed serialized state can create security risk.', 'Review exposed serialized data and avoid accepting untrusted serialized objects; restrict deserialization types.'],
  '90003': ['Missing subresource integrity', 'An external resource lacks an integrity attribute where one could be used.', 'A modified external script or stylesheet may be loaded without integrity verification.', 'Pin trusted resources and add SRI metadata and compatible crossorigin settings where appropriate.'],
  '90011': ['Character encoding mismatch', 'The expected and declared character encodings may differ.', 'Ambiguous parsing may undermine assumptions about response handling.', 'Align declared media type charset with the actual response encoding.'],
  '90022': ['Application error disclosure', 'The response may expose technical application error details.', 'Public errors can reveal sensitive implementation information.', 'Use generic production error messages and protected server diagnostics.'],
  '90030': ['WSDL document detected', 'A Web Service Definition Language document was detected.', 'Service definitions may expose endpoints and operations intended to be restricted.', 'Review whether the service definition is intentionally public and enforce access control on its operations.'],
  '90033': ['Loosely scoped cookie', 'A cookie domain or path may be broader than necessary.', 'Unrelated routes or subdomains may receive cookies unnecessarily.', 'Restrict cookie domain and path to the required scope and prefer host-only session cookies.'],
};

export function zapRuleDetails(value: string) {
  const match = /^zap:(\d{1,10})$/.exec(value);
  if (!match) return null;
  const id = match[1]!;
  const [title, description, impact, remediation] = rules[id] ?? [
    `ZAP rule ${id}`, 'ZAP reported a matching scanner rule. Its specific condition is not described in the local catalog.',
    'Review the exact scanner observation before assessing impact.', 'Consult the linked ZAP rule documentation and verify the observation before making changes.',
  ];
  return { ruleId: id, title, description, impact, remediation, documentationUrl: `https://www.zaproxy.org/docs/alerts/${id}/` };
}
