import Fastify from "fastify";
import formbody from "@fastify/formbody";
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { configuration } from "../dist/config/ConfigurationService.js";
import { HapiSessionService, HAPI_SESSION_COOKIE, HAPI_CSRF_COOKIE } from "../dist/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../dist/identity/sessions/InMemoryHapiSessionRepository.js";
import { registerMemberPortal } from "../dist/routes/memberPortal.js";
import { chooserPage, emailPage, codePage, consentPage } from "../dist/oidc/UniversalLoginPages.js";
import { renderHapiPage } from "../dist/presentation/HapiPagePresentation.js";

process.env.HAPI_ONE_HAPI_BLUE_UI_ENABLED = "true";
process.env.HAPI_MEMBER_PORTAL_ENABLED = "true";
process.env.HAPI_PERSISTENT_SESSIONS_ENABLED = "true";
process.env.HAPI_SECURITY_CENTER_ENABLED = "true";
process.env.HAPI_CONNECTED_APPLICATIONS_ENABLED = "false";
process.env.HAPI_PASSKEY_AUTHENTICATION_ENABLED = "true";
configuration.reload();

const out = "/tmp/hapi-b82b-captures";
mkdirSync(out, { recursive: true });
const app = Fastify();
await app.register(formbody);

const csrf = "synthetic-csrf";
const input = { csrf, emailAvailable: true, passkeyAvailable: true, appleAvailable: true, googleAvailable: true, faceAvailable: false };
const pages = [
  ["signin", chooserPage(input)],
  ["returning", chooserPage({ ...input, continueAs: "Maya Chen" })],
  ["email", emailPage({ csrf })],
  ["verification", codePage({ csrf })],
  ["consent", consentPage({ csrf, brandName: "Elite+", name: "Maya Chen", email: "maya.chen@example.invalid", clientId: "eliteplus-sso-sandbox" })],
  ["success", renderHapiPage({ title: "Authentication complete", heading: "You're all set, Maya.", body: `<p>Taking you back to Elite+.</p><button type="button">Continue to Elite+</button>`, brand: undefined, oneHapiBlue: true })],
];
for (const [path, page] of pages) {
  app.get(`/screen/${path}`, async (_request, reply) =>
    reply.header("Content-Security-Policy", page.contentSecurityPolicy).type("text/html").send(page.html));
}

const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
const established = await sessions.establishSession({
  identitySubjectId: "b82b-synthetic-member",
  authenticationMethod: "HAPI_EMAIL",
});
await registerMemberPortal(app, {
  sessions: () => sessions,
  subject: async () => ({
    id: "b82b-synthetic-member",
    oidcSubject: "b82b-synthetic-subject",
    primaryProvider: "HAPI_EMAIL",
    primaryProviderSubject: "maya.chen@example.invalid",
    email: "maya.chen@example.invalid",
    emailVerified: true,
    displayName: "Maya Chen",
    status: "ACTIVE",
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }),
  methods: async id => [{
    id: "email",
    identitySubjectId: id,
    methodType: "HAPI_EMAIL",
    status: "verified",
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }],
  passkeys: async () => 1,
});

const address = await app.listen({ host: "127.0.0.1", port: 0 });
const browser = await chromium.launch({ headless: true });
try {
  for (const [colorScheme, mode] of [["light", "light"], ["dark", "dark"]]) {
    for (const [width, viewport] of [[390, "mobile"], [1440, "desktop"]]) {
      const context = await browser.newContext({ viewport: { width, height: width === 1440 ? 900 : 844 }, colorScheme });
      const page = await context.newPage();
      for (const [screen] of pages) {
        await page.goto(`${address}/screen/${screen}`, { waitUntil: "networkidle" });
        await page.screenshot({ path: join(out, `${screen}-${mode}-${viewport}.png`), fullPage: screen === "email" || screen === "verification" ? false : true });
      }
      await page.setExtraHTTPHeaders({
        cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}; ${HAPI_CSRF_COOKIE}=${established.csrfToken}`,
      });
      await page.goto(`${address}/account?appearance=${mode}`, { waitUntil: "networkidle" });
      await page.screenshot({ path: join(out, `account-${mode}-${viewport}.png`), fullPage: true });
      await context.close();
    }
  }
} finally {
  await browser.close();
  await app.close();
}
console.log(out);
