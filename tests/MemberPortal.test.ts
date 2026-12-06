import Fastify from "fastify";
import { afterEach, describe, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import { HapiSessionService, HAPI_SESSION_COOKIE } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import type { IdentitySubject } from "../src/models/IdentitySubject.js";
import { registerMemberPortal } from "../src/routes/memberPortal.js";

const flags = ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED", "HAPI_GOOGLE_FEDERATION_ENABLED", "HAPI_APPLE_FEDERATION_ENABLED", "HAPI_PASSKEY_AUTHENTICATION_ENABLED"];
const original = Object.fromEntries(flags.map(flag => [flag, process.env[flag]]));
afterEach(() => {
		for (const flag of flags) {
				if (original[flag] === undefined) delete process.env[flag];
				else process.env[flag] = original[flag];
		}
		configuration.reload();
});

describe("My HAPI ID", () => {
		it("is default-off, requires a session, and only renders the session subject", async () => {
				for (const flag of flags) delete process.env[flag];
				configuration.reload();
				const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
				const subject: IdentitySubject = { id: "member-one", oidcSubject: "opaque", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "one@example.test", email: "one@example.test", emailVerified: true, displayName: "<Member>", status: "ACTIVE", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
				const app = Fastify();
				const requested: string[] = [];
				await registerMemberPortal(app, { sessions: () => sessions, subject: async id => { requested.push(id); return id === subject.id ? subject : undefined; }, methods: async () => [], passkeys: async () => 0 });
				const established = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL" });
				const headers = { cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}` };
				expect((await app.inject({ url: "/account", headers })).statusCode).toBe(404);
				process.env.HAPI_MEMBER_PORTAL_ENABLED = "true";
				process.env.HAPI_PERSISTENT_SESSIONS_ENABLED = "true";
				configuration.reload();
				expect((await app.inject({ url: "/account" })).statusCode).toBe(401);
				const response = await app.inject({ url: "/account?identitySubjectId=member-two", headers });
				expect(response.statusCode).toBe(200);
				expect(requested).toEqual(["member-one"]);
				expect(response.body).toContain("&lt;Member&gt;");
				expect(response.body).toContain("one@example.test");
				expect(response.body).not.toContain(established.sessionToken);
				expect(response.body).not.toContain(established.csrfToken);
				expect(response.body).not.toContain(established.session.tokenHash);
				expect(response.body).not.toContain(established.session.csrfTokenHash);
				expect(response.body).not.toContain("Connect Google");
				expect(response.body).not.toContain('href="/account/sign-in-methods"');
				expect(response.body).toContain("Currently unavailable");
				expect(response.body).not.toContain("Provider off");
				expect(response.body).not.toContain("Profile editing not yet available");
				expect(response.body).not.toContain("Recovery settings are not available yet");
				expect(response.headers["cache-control"]).toBe("no-store");
				expect(response.headers["set-cookie"]).toBeUndefined();
				expect((await app.inject({ url: "/account/member-two", headers })).statusCode).toBe(404);
				subject.status = "DISABLED";
				expect((await app.inject({ url: "/account", headers })).statusCode).toBe(401);
				await app.close();
		});

		it("reports owned active methods and passkeys without treating disabled providers as available", async () => {
				for (const flag of flags) delete process.env[flag];
				process.env.HAPI_MEMBER_PORTAL_ENABLED = "true";
				process.env.HAPI_PERSISTENT_SESSIONS_ENABLED = "true";
				process.env.HAPI_ACCOUNT_LINKING_API_ENABLED = "true";
				configuration.reload();
				const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
				const now = new Date().toISOString();
				const subject: IdentitySubject = { id: "owner", oidcSubject: "opaque", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "owner@example.test", email: "unverified@example.test", emailVerified: false, status: "ACTIVE", createdAt: now, updatedAt: now };
				const app = Fastify();
				const seen: string[] = [];
				await registerMemberPortal(app, {
						sessions: () => sessions, subject: async () => subject,
						methods: async id => { seen.push(id); return [
								{ id: "google", identitySubjectId: id, methodType: "GOOGLE", status: "linked", createdAt: now, updatedAt: now },
								{ id: "apple", identitySubjectId: id, methodType: "APPLE", status: "revoked", createdAt: now, updatedAt: now },
								{ id: "foreign", identitySubjectId: "another", methodType: "HAPI_EMAIL", status: "verified", createdAt: now, updatedAt: now }
						]; },
						passkeys: async id => { seen.push(id); return 1; }
				});
				const established = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "GOOGLE" });
				const headers = { cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}` };
				const response = await app.inject({ url: "/account", headers });
				expect(response.statusCode).toBe(200);
				expect(seen).toEqual(["owner", "owner"]);
				expect(response.body).toContain('<strong>Google</strong><span class="state connected">Connected &middot; Currently unavailable</span>');
				expect(response.body).toContain('<strong>Apple</strong><span class="state">Not connected &middot; Currently unavailable</span>');
				expect(response.body).toContain('<strong>Passkeys</strong><span class="state connected">Connected &middot; Currently unavailable</span>');
				expect(response.body).toContain('<strong>Email</strong><span class="state">Not connected</span>');
				expect(response.body).toContain('href="/account/sign-in-methods"');
				expect(response.body).not.toContain("unverified@example.test");
				expect(response.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
				process.env.HAPI_GOOGLE_FEDERATION_ENABLED = "true";
				process.env.HAPI_APPLE_FEDERATION_ENABLED = "true";
				process.env.HAPI_PASSKEY_AUTHENTICATION_ENABLED = "true";
				configuration.reload();
				const enabled = await app.inject({ url: "/account", headers });
				expect(enabled.body).toContain('<strong>Google</strong><span class="state connected">Connected</span>');
				expect(enabled.body).toContain('<strong>Apple</strong><span class="state">Not connected</span>');
				expect(enabled.body).toContain('<strong>Passkeys</strong><span class="state connected">Connected</span>');
				await sessions.logout(established.sessionToken);
				expect((await app.inject({ url: "/account", headers })).statusCode).toBe(401);
				await app.close();
		});
});