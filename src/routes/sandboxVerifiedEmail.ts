import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import type { EmailVerificationService } from "../email/EmailVerificationService.js";
import { VerificationError } from "../email/VerificationChallenge.js";
import { resolveH1ClientAuthority, type H1ClientAuthority } from "../identity/H1ClientAuthority.js";
import { HAPI_CSRF_HEADER, RECENT_AUTHENTICATION_MAX_AGE_MS } from "./accountAuthenticationMethods.js";
import { HAPI_CSRF_COOKIE, HAPI_SESSION_COOKIE, HapiSessionError, HapiSessionService } from "../identity/sessions/HapiSessionService.js";
import type { IdentityRegistry } from "../identity/IdentityRegistry.js";
import {
	SandboxVerifiedEmailError,
	SandboxVerifiedEmailService,
	type SandboxAliasContext
} from "../identity/sandboxVerifiedEmail/SandboxVerifiedEmailService.js";
import { SANDBOX_EMAIL_ALIAS_CLIENT_ID } from "../identity/sandboxVerifiedEmail/SandboxProofContract.js";

const proofClaimsSchema = z.object({
	v: z.literal(1), kid: z.string().min(1).max(100), iss: z.string().url(), aud: z.string().min(1),
	hapi_subject: z.string().min(1), tenant_id: z.string().uuid(), application_id: z.string().uuid(),
	client_id: z.string().min(1), base44_account_id: z.string().min(1), email: z.string().email(),
	challenge_id: z.string().uuid(), nonce: z.string().min(32).max(100), iat: z.number().int(), exp: z.number().int()
}).strict();
const proofBodySchema = z.object({ claims: proofClaimsSchema, signature: z.string().regex(/^[0-9a-f]{64}$/) }).strict();
const challengeBodySchema = z.object({ consent: z.literal(true) }).strict();
const verifyBodySchema = z.object({ challengeId: z.string().uuid(), code: z.string().regex(/^\d{6,9}$/) }).strict();
const emptyBodySchema = z.object({}).strict();

export type SandboxVerifiedEmailRouteDependencies = {
	sessions?: Pick<HapiSessionService, "resolveSession" | "verifyCsrfToken" | "isRecentlyAuthenticated">;
	authority: H1ClientAuthority;
	service: SandboxVerifiedEmailService;
	verification: Pick<EmailVerificationService, "start" | "verify" | "consume">;
	subjects: Pick<IdentityRegistry, "findById">;
	enabled: () => boolean;
};

type AuthorizedRequest = { context: SandboxAliasContext; hapiSubject: string };

function sessionCookie(request: FastifyRequest): string | undefined {
	return request.headers.cookie?.split(";").map(value => value.trim())
		.find(value => value.startsWith(`${HAPI_SESSION_COOKIE}=`))?.slice(HAPI_SESSION_COOKIE.length + 1);
}

function csrfCookie(request: FastifyRequest): string {
	return request.headers.cookie?.split(";").map(value => value.trim())
		.find(value => value.startsWith(`${HAPI_CSRF_COOKIE}=`))?.slice(HAPI_CSRF_COOKIE.length + 1) ?? "";
}

function sendFailure(reply: FastifyReply, error: unknown) {
	if (error instanceof HapiSessionError) return reply.code(401).send({ error: "authentication_required" });
	if (error instanceof VerificationError) return reply.code(error.statusCode).send({ error: "request_rejected" });
	if (error instanceof SandboxVerifiedEmailError) {
		const status = error.code === "CONSENT_REQUIRED" ? 400 : error.code === "ALREADY_BOUND" ? 409 : 400;
		return reply.code(status).send({ error: error.code.toLowerCase() });
	}
	throw error;
}

export async function registerSandboxVerifiedEmailRoutes(
	app: FastifyInstance,
	dependencies: SandboxVerifiedEmailRouteDependencies
): Promise<void> {
	const sessions = dependencies.sessions ?? new HapiSessionService();
	const authenticate = async (request: FastifyRequest, reply: FastifyReply): Promise<AuthorizedRequest | undefined> => {
		if (!dependencies.enabled()) {
			reply.code(404).send({ error: "not_found" });
			return undefined;
		}
		const token = sessionCookie(request);
		if (!token) {
			reply.code(401).send({ error: "authentication_required" });
			return undefined;
		}
		try {
			const session = await sessions.resolveSession(token);
			if (session.clientId !== SANDBOX_EMAIL_ALIAS_CLIENT_ID || session.authenticationMethod !== "HAPI_EMAIL") {
				reply.code(403).send({ error: "application_not_authorized" });
				return undefined;
			}
			const csrfHeader = request.headers[HAPI_CSRF_HEADER];
			sessions.verifyCsrfToken(session, typeof csrfHeader === "string" ? csrfHeader : csrfCookie(request));
			if (!sessions.isRecentlyAuthenticated(session, RECENT_AUTHENTICATION_MAX_AGE_MS)) {
				reply.code(428).send({ error: "step_up_required" });
				return undefined;
			}
			const subject = await dependencies.subjects.findById(session.identitySubjectId);
			if (!subject || subject.status !== "ACTIVE") {
				reply.code(403).send({ error: "subject_not_eligible" });
				return undefined;
			}
			const authorized = await resolveH1ClientAuthority(session.clientId, dependencies.authority);
			const applicationId = authorized.context.applicationId;
			if (!applicationId) {
				reply.code(403).send({ error: "application_not_authorized" });
				return undefined;
			}
			return { context: {
				identitySubjectId: subject.id,
				tenantId: authorized.context.tenantId,
				applicationId,
				clientId: authorized.clientId
			}, hapiSubject: subject.oidcSubject };
		} catch (error) {
			if (error instanceof HapiSessionError || error instanceof VerificationError) {
				if (error instanceof HapiSessionError && error.code === "csrf_token_invalid") {
					reply.code(403).send({ error: "csrf_invalid" });
					return undefined;
				}
			return sendFailure(reply, error);
			}
			throw error;
		}
	};
	const readBody = <T>(schema: z.ZodType<T>, request: FastifyRequest, reply: FastifyReply): T | undefined => {
		const parsed = schema.safeParse(request.body ?? {});
		if (!parsed.success) {
			reply.code(400).send({ error: "invalid_request" });
			return undefined;
		}
		return parsed.data;
	};
	const context = async (request: FastifyRequest, reply: FastifyReply) => {
		reply.header("Cache-Control", "no-store");
		return authenticate(request, reply);
	};
	const prefix = "/account/sandbox-verified-email";

	app.post(`${prefix}/proof-challenges`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		const body = readBody(challengeBodySchema, request, reply);
		if (!body) return reply;
		try {
			return await dependencies.service.startProofChallenge({ ...authorized.context,
				hapiSubject: authorized.hapiSubject, consent: body.consent });
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/proof`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		const body = readBody(proofBodySchema, request, reply);
		if (!body) return reply;
		try {
			await dependencies.service.completeProofChallenge(body.claims, body.signature, authorized.context);
			return { bound: true };
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/email`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		if (!readBody(emptyBodySchema, request, reply)) return reply;
		try {
			if (!await dependencies.service.isBound(authorized.context)) return reply.code(403).send({ error: "account_not_bound" });
			return await dependencies.verification.start(
				{ tenantId: authorized.context.tenantId, applicationId: authorized.context.applicationId },
				dependencies.service.getAliasEmail(), "SANDBOX_ALIAS");
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/email/verify`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		const body = readBody(verifyBodySchema, request, reply);
		if (!body) return reply;
		try {
			const emailContext = { tenantId: authorized.context.tenantId, applicationId: authorized.context.applicationId };
			const verified = await dependencies.verification.verify(emailContext, body.challengeId, body.code, "SANDBOX_ALIAS");
			await dependencies.verification.consume(emailContext, verified.verificationId,
				dependencies.service.getAliasEmail(), "SANDBOX_ALIAS");
			await dependencies.service.setVerifiedAlias(authorized.context, verified.verificationId);
			return { verified: true };
		} catch (error) { return sendFailure(reply, error); }
	});

	app.post(`${prefix}/revoke`, async (request, reply) => {
		const authorized = await context(request, reply);
		if (!authorized) return reply;
		if (!readBody(emptyBodySchema, request, reply)) return reply;
		try {
			await dependencies.service.revoke(authorized.context);
			return { revoked: true };
		} catch (error) { return sendFailure(reply, error); }
	});
}