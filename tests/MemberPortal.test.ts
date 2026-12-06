import Fastify from "fastify";
import { afterEach, describe, expect, it } from "vitest";
import { configuration } from "../src/config/ConfigurationService.js";
import type { ConnectedApplication } from "../src/identity/ConnectedApplicationsRepository.js";
import { HapiSessionService, HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE } from "../src/identity/sessions/HapiSessionService.js";
import { InMemoryHapiSessionRepository } from "../src/identity/sessions/InMemoryHapiSessionRepository.js";
import type { IdentitySubject } from "../src/models/IdentitySubject.js";
import { registerMemberPortal } from "../src/routes/memberPortal.js";

const flags = ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED", "HAPI_CONNECTED_APPLICATIONS_ENABLED", "HAPI_GOOGLE_FEDERATION_ENABLED", "HAPI_APPLE_FEDERATION_ENABLED", "HAPI_PASSKEY_AUTHENTICATION_ENABLED", "HAPI_SECURITY_CENTER_ENABLED"];
const original = Object.fromEntries(flags.map(flag => [flag, process.env[flag]]));
afterEach(() => {
		for (const flag of flags) {
				if (original[flag] === undefined) delete process.env[flag];
				else process.env[flag] = original[flag];
		}
		configuration.reload();
});

describe("My HAPI ID", () => {
		it("gates the Security Center and derives its subject only from the session", async () => {
				for (const flag of flags) delete process.env[flag];
				process.env.HAPI_MEMBER_PORTAL_ENABLED = "true";
				process.env.HAPI_PERSISTENT_SESSIONS_ENABLED = "true";
				configuration.reload();
				const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
				const now = new Date().toISOString();
				const subject: IdentitySubject = { id: "owner", oidcSubject: "opaque", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "owner@example.test", emailVerified: true, status: "ACTIVE", createdAt: now, updatedAt: now };
				const seen: string[] = [];
				const app = Fastify();
				await registerMemberPortal(app, { sessions: () => sessions, subject: async id => { seen.push(id); return id === subject.id ? subject : undefined; } });
				const established = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL" });
				const headers = { cookie: `${HAPI_SESSION_COOKIE}=${established.sessionToken}` };
				expect((await app.inject({ url: "/account/security", headers })).statusCode).toBe(404);
				process.env.HAPI_SECURITY_CENTER_ENABLED = "true";
				configuration.reload();
				const anonymous = await app.inject({ url: "/account/security?return_to=https%3A%2F%2Funtrusted.example" });
				expect(anonymous.statusCode).toBe(401);
				expect(anonymous.body).toContain("Return to the application you were using and sign in again");
				expect(anonymous.body).not.toContain("untrusted.example");
				expect(anonymous.headers.location).toBeUndefined();
				expect(anonymous.headers["cache-control"]).toBe("no-store");
				expect(anonymous.headers["referrer-policy"]).toBe("no-referrer");
				expect(anonymous.headers["x-frame-options"]).toBe("DENY");
				expect(anonymous.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
				const response = await app.inject({ url: "/account/security?identitySubjectId=other", headers });
				expect(response.statusCode).toBe(200);
				expect(seen).toEqual(["owner"]);
				expect(response.body).not.toContain(established.sessionToken);
				expect(response.headers["cache-control"]).toBe("no-store");
				expect(response.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
				expect((await app.inject({ url: "/account/security/other", headers })).statusCode).toBe(404);
				process.env.HAPI_MEMBER_PORTAL_ENABLED = "false";
				configuration.reload();
				expect((await app.inject({ url: "/account/security", headers })).statusCode).toBe(404);
				await app.close();
		});

		it("shows only owned methods, active sessions and safe successful activity", async () => {
				for (const flag of flags) delete process.env[flag];
				for (const flag of ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_SECURITY_CENTER_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED", "HAPI_ACCOUNT_LINKING_API_ENABLED"]) process.env[flag] = "true";
				configuration.reload();
				const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
				const now = new Date().toISOString();
				const subject: IdentitySubject = { id: "owner", oidcSubject: "opaque", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "owner@example.test", email: "owner@example.test", emailVerified: true, status: "ACTIVE", createdAt: now, updatedAt: now };
				const current = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL" });
				const other = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "GOOGLE", deviceLabel: "<Personal phone>" });
				const revoked = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL", deviceLabel: "Revoked device" });
				await sessions.logout(revoked.sessionToken);
				await sessions.establishSession({ identitySubjectId: "another", authenticationMethod: "HAPI_EMAIL", deviceLabel: "Foreign device" });
				const calls: string[] = [];
				const app = Fastify();
				await registerMemberPortal(app, {
						sessions: () => sessions, subject: async id => { calls.push(id); return id === subject.id ? subject : undefined; },
						methods: async id => { calls.push(id); return [
								{ id: "email", identitySubjectId: id, methodType: "HAPI_EMAIL", status: "verified", createdAt: now, updatedAt: now },
								{ id: "google", identitySubjectId: id, methodType: "GOOGLE", status: "linked", createdAt: now, updatedAt: now },
								{ id: "apple", identitySubjectId: id, methodType: "APPLE", status: "revoked", createdAt: now, updatedAt: now },
								{ id: "foreign", identitySubjectId: "another", methodType: "APPLE", status: "linked", createdAt: now, updatedAt: now }
						]; },
						passkeys: async id => { calls.push(id); return 2; },
						audit: async id => { calls.push(id); return [
								{ id: "audit-secret", identitySubjectId: id, provider: "GOOGLE", providerIssuer: "private-issuer", providerSubjectRef: "private-reference", evidenceReference: "private-evidence", action: "LINK", outcome: "SUCCEEDED", occurredAt: now },
								{ id: "rejected-secret", identitySubjectId: id, provider: "APPLE", providerIssuer: "private-issuer", providerSubjectRef: "private-reference", action: "UNLINK", outcome: "REJECTED_CONFLICT", occurredAt: now },
								{ id: "foreign-secret", identitySubjectId: "another", provider: "APPLE", providerIssuer: "private-issuer", providerSubjectRef: "private-reference", action: "LINK", outcome: "SUCCEEDED", occurredAt: now }
						]; }
				});
				const headers = { cookie: `${HAPI_SESSION_COOKIE}=${current.sessionToken}; ${HAPI_CSRF_COOKIE}=${current.csrfToken}` };
				const response = await app.inject({ url: "/account/security?identitySubjectId=another", headers });
				expect(response.statusCode).toBe(200);
				expect(calls).toEqual(["owner", "owner", "owner", "owner"]);
				expect(response.body).toContain("owner@example.test");
				expect(response.body).toContain("2 passkeys are registered.");
				expect(response.body).toContain("Connected &middot; Currently unavailable");
				expect(response.body).toContain("Not connected &middot; Currently unavailable");
				expect(response.body).toContain("&lt;Personal phone&gt;");
				expect(response.body).toContain("Google connected");
				expect(response.body).toContain('href="/account/sign-in-methods"');
				expect(response.body).not.toContain("To manage your sign-in methods, return to your application");
				const missingCsrf = await app.inject({ url: "/account/security", headers: { cookie: `${HAPI_SESSION_COOKIE}=${current.sessionToken}` } });
				expect(missingCsrf.statusCode).toBe(200);
				expect(missingCsrf.body).not.toContain('href="/account/sign-in-methods"');
				expect(missingCsrf.body).toContain("To manage your sign-in methods, return to your application and sign in again.");
				const wrongCsrf = await app.inject({ url: "/account/security", headers: { cookie: `${HAPI_SESSION_COOKIE}=${current.sessionToken}; ${HAPI_CSRF_COOKIE}=wrong` } });
				expect(wrongCsrf.body).not.toContain('href="/account/sign-in-methods"');
				expect(wrongCsrf.body).toContain("To manage your sign-in methods, return to your application and sign in again.");
				const otherCsrf = await app.inject({ url: "/account/security", headers: { cookie: `${HAPI_SESSION_COOKIE}=${current.sessionToken}; ${HAPI_CSRF_COOKIE}=${other.csrfToken}` } });
				expect(otherCsrf.body).not.toContain('href="/account/sign-in-methods"');
				expect(otherCsrf.body).toContain("To manage your sign-in methods, return to your application and sign in again.");
				process.env.HAPI_GOOGLE_FEDERATION_ENABLED = "true";
				process.env.HAPI_APPLE_FEDERATION_ENABLED = "true";
				process.env.HAPI_PASSKEY_AUTHENTICATION_ENABLED = "true";
				configuration.reload();
				const enabled = await app.inject({ url: "/account/security", headers });
				expect(enabled.body).toContain('<strong>Google</strong><span class="state connected">Connected</span>');
				expect(enabled.body).toContain('<strong>Apple</strong><span class="state">Not connected</span>');
				expect(enabled.body).toContain('<strong>Passkeys</strong><span class="state connected">Connected</span>');
				for (const value of ["Foreign device", "Revoked device", "Apple disconnected", "Apple connected", "private-issuer", "private-reference", "private-evidence", current.sessionToken, current.csrfToken, current.session.tokenHash, other.sessionToken, other.session.id]) {
						expect(response.body).not.toContain(value);
				}
				expect(response.body).not.toMatch(/<button|Sign out|Revoke|Add a passkey/i);
				const home = await app.inject({ url: "/account", headers });
				expect(home.body).toContain('href="/account/security"');
				await app.close();
		});

		it("rejects expired, revoked and inactive-subject sessions", async () => {
				for (const flag of flags) delete process.env[flag];
				for (const flag of ["HAPI_MEMBER_PORTAL_ENABLED", "HAPI_SECURITY_CENTER_ENABLED", "HAPI_PERSISTENT_SESSIONS_ENABLED"]) process.env[flag] = "true";
				configuration.reload();
				let now = Date.now();
				const sessions = new HapiSessionService(new InMemoryHapiSessionRepository(), undefined, () => new Date(now));
				const subject: IdentitySubject = { id: "owner", oidcSubject: "opaque", primaryProvider: "HAPI_EMAIL", primaryProviderSubject: "owner@example.test", status: "ACTIVE", createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString() };
				const app = Fastify();
				await registerMemberPortal(app, { sessions: () => sessions, subject: async () => subject, methods: async () => [], passkeys: async () => undefined, audit: async () => [] });
				const expired = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL" });
				const expiredHeaders = { cookie: `${HAPI_SESSION_COOKIE}=${expired.sessionToken}` };
				now = Date.parse(expired.session.absoluteExpiresAt) + 1;
				const expiredResponse = await app.inject({ url: "/account/security", headers: expiredHeaders });
				expect(expiredResponse.statusCode).toBe(401);
				expect(expiredResponse.body).toContain("Return to the application you were using and sign in again");
				const revoked = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL" });
				await sessions.logout(revoked.sessionToken);
				expect((await app.inject({ url: "/account/security", headers: { cookie: `${HAPI_SESSION_COOKIE}=${revoked.sessionToken}` } })).statusCode).toBe(401);
				const disabled = await sessions.establishSession({ identitySubjectId: subject.id, authenticationMethod: "HAPI_EMAIL" });
				subject.status = "DISABLED";
				expect((await app.inject({ url: "/account/security", headers: { cookie: `${HAPI_SESSION_COOKIE}=${disabled.sessionToken}` } })).statusCode).toBe(401);
				await app.close();
		});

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
				expect((await app.inject({ url: "/account/connected-apps", headers })).statusCode).toBe(404);
				expect((await app.inject({ url: "/account/connected-apps/data", headers })).statusCode).toBe(404);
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

		it("lists only the authenticated member's recorded applications and reports incomplete lifecycle coverage", async () => {
				for (const flag of flags) delete process.env[flag];
				process.env.HAPI_MEMBER_PORTAL_ENABLED = "true";
				process.env.HAPI_PERSISTENT_SESSIONS_ENABLED = "true";
				process.env.HAPI_CONNECTED_APPLICATIONS_ENABLED = "true";
				configuration.reload();
				const sessions = new HapiSessionService(new InMemoryHapiSessionRepository());
				const now = "2026-12-01T10:00:00.000Z";
				const members: IdentitySubject[] = ["member-one", "member-two"].map(id => ({
						id, oidcSubject: `opaque-${id}`, primaryProvider: "HAPI_EMAIL",
						primaryProviderSubject: `${id}@example.test`, email: `${id}@example.test`,
						emailVerified: true, status: "ACTIVE", createdAt: now, updatedAt: now
				}));
				const records: Record<string, ConnectedApplication[]> = {
						"member-one": [
								{ name: "<Elite+>", status: "verified", connectedAt: now },
								{ name: "Companion", status: "suspended", connectedAt: now }
						],
						"member-two": [{ name: "Other Member App", status: "verified", connectedAt: now }]
				};
				const requested: string[] = [];
				let databaseAvailable = true;
				const app = Fastify({ logger: false });
				await registerMemberPortal(app, {
						sessions: () => sessions,
						subject: async id => members.find(member => member.id === id),
						methods: async () => [],
						passkeys: async () => 0,
						applications: {
								listByIdentitySubject: async id => {
										requested.push(id);
										if (!databaseAvailable) throw new Error("private database diagnostics");
										return { applications: records[id] ?? [], hasMore: false };
								}
						}
				});
				const first = await sessions.establishSession({ identitySubjectId: "member-one", authenticationMethod: "HAPI_EMAIL" });
				const headers = { cookie: `${HAPI_SESSION_COOKIE}=${first.sessionToken}` };

				expect((await app.inject({ url: "/account/connected-apps/data" })).statusCode).toBe(401);
				expect((await app.inject({ url: "/account/connected-apps" })).statusCode).toBe(401);
				const data = await app.inject({
						url: "/account/connected-apps/data?identitySubjectId=member-two",
						headers
				});
				expect(data.statusCode).toBe(200);
				expect(data.json()).toEqual({
						applications: [
								{ name: "<Elite+>", status: "verified", connectedAt: now },
								{ name: "Companion", status: "suspended", connectedAt: now }
						],
						hasMore: false,
						completeness: {
								enumeratedStatuses: ["verified", "suspended"],
								registeredApplications: "not_member_connections",
								pendingProofs: "not_enumerated",
								revokedConnections: "not_retained"
						}
				});
				expect(data.body).not.toContain("Other Member App");
				expect(data.body).not.toContain("externalAccountId");
				expect(data.body).not.toContain(first.sessionToken);
				expect(data.body).not.toContain(first.csrfToken);
				expect(data.headers["cache-control"]).toBe("no-store");

				const page = await app.inject({ url: "/account/connected-apps", headers });
				expect(page.statusCode).toBe(200);
				expect(page.body).toContain("&lt;Elite+&gt;");
				expect(page.body).toContain(">Verified</span>");
				expect(page.body).toContain(">Suspended</span>");
				expect(page.body).toContain("Pending ownership proofs");
				expect(page.body).toContain("Commerce entitlements");
				expect(page.body).not.toContain("Other Member App");
				const cspNonce = page.headers["content-security-policy"]?.match(/style-src 'nonce-([^']+)'/)?.[1];
				expect(cspNonce).toBeTruthy();
				expect(page.body).toContain(`<style nonce="${cspNonce}">`);
				expect(page.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
				expect(page.headers["cache-control"]).toBe("no-store");
				expect(page.headers["referrer-policy"]).toBe("no-referrer");
				expect(page.headers["x-frame-options"]).toBe("DENY");
				databaseAvailable = false;
				const unavailable = await app.inject({ url: "/account/connected-apps/data", headers });
				expect(unavailable.statusCode).toBe(503);
				expect(unavailable.json()).toEqual({ error: "CONNECTED_APPLICATIONS_UNAVAILABLE" });
				expect(unavailable.body).not.toContain("private database diagnostics");
				const unavailablePage = await app.inject({ url: "/account/connected-apps", headers });
				expect(unavailablePage.statusCode).toBe(503);
				expect(unavailablePage.body).not.toContain("private database diagnostics");
				expect(requested).toEqual(["member-one", "member-one", "member-one", "member-one"]);
				await app.close();
		});
});