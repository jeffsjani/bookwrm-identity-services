import { randomBytes, randomUUID } from "node:crypto";
import { normalizeEmail } from "../../email/EmailNormalizationService.js";
import {
	SANDBOX_EMAIL_ALIAS_AUDIENCE,
	SANDBOX_EMAIL_ALIAS_CLIENT_ID,
	assertSandboxProofSecret,
	verifySandboxProofSignature,
	type SandboxProofClaims,
	type SandboxProofKey
} from "./SandboxProofContract.js";

export const SANDBOX_PROOF_CHALLENGE_TTL_MS = 5 * 60_000;
const MAX_PROOF_TTL_SECONDS = 120;
const MAX_PROOF_CLOCK_SKEW_SECONDS = 30;

export type SandboxProofChallenge = {
	id: string;
	keyId: string;
	identitySubjectId: string;
	hapiSubject: string;
	hapiSessionId: string;
	tenantId: string;
	applicationId: string;
	clientId: string;
	base44AccountId: string;
	email: string;
	nonce: string;
	createdAt: number;
	expiresAt: number;
	status: "PENDING" | "CONSUMED";
};

export type SandboxAliasBinding = {
	id: string;
	identitySubjectId: string;
	hapiSubject: string;
	consentedSessionId: string;
	tenantId: string;
	applicationId: string;
	clientId: string;
	base44AccountId: string;
	base44Email: string;
	consentedAt: number;
	status: "ACTIVE" | "REVOKED";
	aliasEmail?: string;
	aliasVerifiedAt?: number;
	aliasVerificationId?: string;
	pendingEmailChallengeId?: string;
	pendingEmailSessionId?: string;
	updatedAt: number;
};

export type SandboxAliasContext = {
	identitySubjectId: string;
	tenantId: string;
	applicationId: string;
	clientId: string;
};

export type SandboxAliasSessionContext = SandboxAliasContext & { sessionId: string };

export interface SandboxVerifiedEmailRepository {
	createChallenge(challenge: SandboxProofChallenge): Promise<void>;
	findChallenge(id: string): Promise<SandboxProofChallenge | undefined>;
	consumeChallengeAndBind(id: string, now: number, binding: SandboxAliasBinding): Promise<SandboxAliasBinding | undefined>;
	findActiveBinding(context: SandboxAliasContext): Promise<SandboxAliasBinding | undefined>;
	resolveAliasForOidcSubject(oidcSubject: string, clientId: string, base44AccountId: string, expectedEmail: string):
		Promise<{ email: string; emailVerified: true } | undefined>;
	recordEmailChallenge(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean>;
	emailChallengeMatchesSession(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean>;
	setVerifiedAlias(context: SandboxAliasContext, email: string, sessionId: string, challengeId: string,
		verificationId: string, verifiedAt: number): Promise<boolean>;
	revoke(context: SandboxAliasContext, revokedAt: number): Promise<boolean>;
}

export type SandboxVerifiedEmailConfiguration = {
	issuer: string;
	expectedBase44AccountId: string;
	expectedEmail: string;
	keys: readonly SandboxProofKey[];
};

export type SandboxProofChallengeResponse = {
	v: 1;
	kid: string;
	iss: string;
	aud: string;
	hapi_subject: string;
	tenant_id: string;
	application_id: string;
	client_id: string;
	base44_account_id: string;
	email: string;
	challenge_id: string;
	nonce: string;
	challenge_expires_at: number;
};

export class SandboxVerifiedEmailError extends Error {
	constructor(readonly code: "INVALID_PROOF" | "CHALLENGE_EXPIRED" | "ALREADY_BOUND" | "NOT_BOUND" | "CONSENT_REQUIRED") {
		super(code);
	}
}

export class SandboxVerifiedEmailService {
	private readonly expectedEmail: string;
	private readonly clock: () => number;

	constructor(
		private readonly repository: SandboxVerifiedEmailRepository,
		private readonly configuration: SandboxVerifiedEmailConfiguration,
		clock: () => number = Date.now
	) {
		this.clock = clock;
		this.expectedEmail = normalizeEmail(configuration.expectedEmail);
		let issuer: URL;
		try { issuer = new URL(configuration.issuer); } catch { throw new Error("B4B sandbox Base44 issuer must be an HTTPS URL"); }
		if (issuer.protocol !== "https:" || !/^[A-Za-z0-9_-]{1,100}$/.test(configuration.expectedBase44AccountId) ||
			configuration.keys.length === 0) {
			throw new Error("B4B sandbox proof configuration is incomplete");
		}
		if (new Set(configuration.keys.map(key => key.kid)).size !== configuration.keys.length ||
			configuration.keys.some(key => !/^[A-Za-z0-9._-]{1,100}$/.test(key.kid))) {
			throw new Error("B4B sandbox proof key identifiers must be unique and non-empty");
		}
		for (const key of configuration.keys) assertSandboxProofSecret(key.secret);
	}

	async startProofChallenge(input: SandboxAliasSessionContext & { hapiSubject: string; consent: boolean }): Promise<SandboxProofChallengeResponse> {
		if (input.consent !== true) throw new SandboxVerifiedEmailError("CONSENT_REQUIRED");
		if (input.clientId !== SANDBOX_EMAIL_ALIAS_CLIENT_ID) throw new SandboxVerifiedEmailError("INVALID_PROOF");
		if (await this.repository.findActiveBinding(input)) throw new SandboxVerifiedEmailError("ALREADY_BOUND");
		const now = this.clock();
		const challenge: SandboxProofChallenge = {
			id: randomUUID(), keyId: this.configuration.keys[0].kid,
			identitySubjectId: input.identitySubjectId, hapiSubject: input.hapiSubject,
			hapiSessionId: input.sessionId, tenantId: input.tenantId,
			applicationId: input.applicationId, clientId: input.clientId,
			base44AccountId: this.configuration.expectedBase44AccountId,
			email: this.expectedEmail, nonce: randomBytes(32).toString("base64url"),
			createdAt: now, expiresAt: now + SANDBOX_PROOF_CHALLENGE_TTL_MS, status: "PENDING"
		};
		await this.repository.createChallenge(challenge);
		return {
			v: 1, kid: challenge.keyId, iss: this.configuration.issuer,
			aud: SANDBOX_EMAIL_ALIAS_AUDIENCE, hapi_subject: challenge.hapiSubject,
			tenant_id: challenge.tenantId, application_id: challenge.applicationId,
			client_id: challenge.clientId, base44_account_id: challenge.base44AccountId,
			email: challenge.email, challenge_id: challenge.id, nonce: challenge.nonce,
			challenge_expires_at: Math.floor(challenge.expiresAt / 1000)
		};
	}

	async completeProofChallenge(
		claims: SandboxProofClaims,
		signature: string,
		context: SandboxAliasSessionContext
	): Promise<SandboxAliasBinding> {
		const challenge = await this.repository.findChallenge(claims.challenge_id);
		const now = this.clock();
		if (!challenge || challenge.status !== "PENDING") throw new SandboxVerifiedEmailError("INVALID_PROOF");
		if (challenge.expiresAt <= now) throw new SandboxVerifiedEmailError("CHALLENGE_EXPIRED");
		if (challenge.identitySubjectId !== context.identitySubjectId || challenge.hapiSessionId !== context.sessionId ||
			challenge.tenantId !== context.tenantId ||
			challenge.applicationId !== context.applicationId || challenge.clientId !== context.clientId) {
			throw new SandboxVerifiedEmailError("INVALID_PROOF");
		}
		const nowSeconds = Math.floor(now / 1000);
		if (claims.v !== 1 || claims.kid !== challenge.keyId || claims.iss !== this.configuration.issuer ||
			claims.aud !== SANDBOX_EMAIL_ALIAS_AUDIENCE ||
			claims.hapi_subject !== challenge.hapiSubject || claims.tenant_id !== challenge.tenantId ||
			claims.application_id !== challenge.applicationId || claims.client_id !== challenge.clientId ||
			claims.base44_account_id !== challenge.base44AccountId || claims.email !== challenge.email ||
			claims.challenge_id !== challenge.id || claims.nonce !== challenge.nonce ||
			!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) ||
			claims.iat < Math.floor(challenge.createdAt / 1000) - MAX_PROOF_CLOCK_SKEW_SECONDS ||
			claims.iat > nowSeconds + MAX_PROOF_CLOCK_SKEW_SECONDS || claims.exp <= nowSeconds ||
			claims.exp > Math.floor(challenge.expiresAt / 1000) || claims.exp <= claims.iat ||
			claims.exp - claims.iat > MAX_PROOF_TTL_SECONDS ||
			!verifySandboxProofSignature(claims, signature, this.configuration.keys)) {
			throw new SandboxVerifiedEmailError("INVALID_PROOF");
		}
		const binding: SandboxAliasBinding = {
			id: randomUUID(), identitySubjectId: challenge.identitySubjectId, hapiSubject: challenge.hapiSubject,
			consentedSessionId: challenge.hapiSessionId,
			tenantId: challenge.tenantId,
			applicationId: challenge.applicationId, clientId: challenge.clientId,
			base44AccountId: challenge.base44AccountId, base44Email: challenge.email,
			consentedAt: challenge.createdAt, status: "ACTIVE", updatedAt: now
		};
		const bound = await this.repository.consumeChallengeAndBind(challenge.id, now, binding);
		if (!bound) throw new SandboxVerifiedEmailError("INVALID_PROOF");
		return bound;
	}

	async recordEmailChallenge(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<void> {
		if (!/^[0-9a-f-]{36}$/i.test(challengeId) ||
			!await this.repository.recordEmailChallenge(context, sessionId, challengeId)) {
			throw new SandboxVerifiedEmailError("NOT_BOUND");
		}
	}

	async emailChallengeMatchesSession(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean> {
		return this.repository.emailChallengeMatchesSession(context, sessionId, challengeId);
	}

	async setVerifiedAlias(context: SandboxAliasContext, sessionId: string, challengeId: string, verificationId: string): Promise<void> {
		const binding = await this.repository.findActiveBinding(context);
		if (!binding || binding.base44Email !== this.expectedEmail || binding.clientId !== SANDBOX_EMAIL_ALIAS_CLIENT_ID ||
			binding.consentedSessionId !== sessionId || !/^[0-9a-f-]{36}$/i.test(challengeId) ||
			!/^[0-9a-f-]{36}$/i.test(verificationId)) {
			throw new SandboxVerifiedEmailError("NOT_BOUND");
		}
		if (!await this.repository.setVerifiedAlias(context, binding.base44Email, sessionId, challengeId,
			verificationId, this.clock())) {
			throw new SandboxVerifiedEmailError("NOT_BOUND");
		}
	}

	getAliasEmail(): string {
		return this.expectedEmail;
	}

	async isBound(context: SandboxAliasContext): Promise<boolean> {
		return Boolean(await this.repository.findActiveBinding(context));
	}

	async getStatus(context: SandboxAliasContext): Promise<{ bound: boolean; emailVerified: boolean }> {
		const binding = await this.repository.findActiveBinding(context);
		return {
			bound: Boolean(binding),
			emailVerified: Boolean(binding?.aliasEmail && binding.aliasVerifiedAt &&
				binding.aliasEmail === this.expectedEmail && binding.base44Email === this.expectedEmail)
		};
	}

	async resolveAlias(context: SandboxAliasContext): Promise<{ email: string; emailVerified: true } | undefined> {
		if (context.clientId !== SANDBOX_EMAIL_ALIAS_CLIENT_ID) return undefined;
		const binding = await this.repository.findActiveBinding(context);
		if (!binding || !binding.aliasEmail || !binding.aliasVerifiedAt || binding.aliasEmail !== this.expectedEmail) return undefined;
		return { email: binding.aliasEmail, emailVerified: true };
	}

	async revoke(context: SandboxAliasContext): Promise<void> {
		if (!await this.repository.revoke(context, this.clock())) throw new SandboxVerifiedEmailError("NOT_BOUND");
	}
}

export class InMemorySandboxVerifiedEmailRepository implements SandboxVerifiedEmailRepository {
	private readonly challenges = new Map<string, SandboxProofChallenge>();
	private readonly bindings = new Map<string, SandboxAliasBinding>();
	readonly audit: Array<{ type: "ACCOUNT_BOUND" | "EMAIL_VERIFIED" | "BINDING_REVOKED"; bindingId: string; occurredAt: number; verificationId?: string }> = [];

	async createChallenge(challenge: SandboxProofChallenge): Promise<void> {
		this.challenges.set(challenge.id, structuredClone(challenge));
	}

	async findChallenge(id: string): Promise<SandboxProofChallenge | undefined> {
		const challenge = this.challenges.get(id);
		return challenge ? structuredClone(challenge) : undefined;
	}

	async consumeChallengeAndBind(id: string, now: number, binding: SandboxAliasBinding): Promise<SandboxAliasBinding | undefined> {
		const challenge = this.challenges.get(id);
		if (!challenge || challenge.status !== "PENDING" || challenge.expiresAt <= now ||
			challenge.identitySubjectId !== binding.identitySubjectId || challenge.tenantId !== binding.tenantId ||
			challenge.hapiSubject !== binding.hapiSubject || challenge.hapiSessionId !== binding.consentedSessionId ||
			challenge.applicationId !== binding.applicationId || challenge.clientId !== binding.clientId ||
			challenge.base44AccountId !== binding.base44AccountId || challenge.email !== binding.base44Email) return undefined;
		if ([...this.bindings.values()].some(existing => existing.status === "ACTIVE" &&
			(existing.identitySubjectId === binding.identitySubjectId && existing.applicationId === binding.applicationId && existing.clientId === binding.clientId ||
			 existing.base44AccountId === binding.base44AccountId && existing.applicationId === binding.applicationId && existing.clientId === binding.clientId))) {
			return undefined;
		}
		challenge.status = "CONSUMED";
		this.bindings.set(binding.id, structuredClone(binding));
		this.audit.push({ type: "ACCOUNT_BOUND", bindingId: binding.id, occurredAt: now });
		return structuredClone(binding);
	}

	async findActiveBinding(context: SandboxAliasContext): Promise<SandboxAliasBinding | undefined> {
		const binding = [...this.bindings.values()].find(item => item.status === "ACTIVE" &&
			item.identitySubjectId === context.identitySubjectId && item.tenantId === context.tenantId &&
			item.applicationId === context.applicationId && item.clientId === context.clientId);
		return binding ? structuredClone(binding) : undefined;
	}

	async resolveAliasForOidcSubject(oidcSubject: string, clientId: string, base44AccountId: string,
		expectedEmail: string): Promise<{ email: string; emailVerified: true } | undefined> {
		const binding = [...this.bindings.values()].find(item => item.status === "ACTIVE" &&
			item.hapiSubject === oidcSubject && item.clientId === clientId &&
			item.base44AccountId === base44AccountId && item.base44Email === expectedEmail &&
			item.aliasEmail === expectedEmail && item.aliasVerifiedAt);
		return binding?.aliasEmail ? { email: binding.aliasEmail, emailVerified: true } : undefined;
	}

	async recordEmailChallenge(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean> {
		const binding = [...this.bindings.values()].find(item => item.status === "ACTIVE" &&
			item.identitySubjectId === context.identitySubjectId && item.tenantId === context.tenantId &&
			item.applicationId === context.applicationId && item.clientId === context.clientId &&
			item.consentedSessionId === sessionId);
		if (!binding) return false;
		binding.pendingEmailChallengeId = challengeId;
		binding.pendingEmailSessionId = sessionId;
		return true;
	}

	async emailChallengeMatchesSession(context: SandboxAliasContext, sessionId: string, challengeId: string): Promise<boolean> {
		return [...this.bindings.values()].some(item => item.status === "ACTIVE" &&
			item.identitySubjectId === context.identitySubjectId && item.tenantId === context.tenantId &&
			item.applicationId === context.applicationId && item.clientId === context.clientId &&
			item.pendingEmailChallengeId === challengeId && item.pendingEmailSessionId === sessionId &&
			item.consentedSessionId === sessionId);
	}

	async setVerifiedAlias(context: SandboxAliasContext, email: string, sessionId: string, challengeId: string,
		verificationId: string, verifiedAt: number): Promise<boolean> {
		const binding = [...this.bindings.values()].find(item => item.status === "ACTIVE" &&
			item.identitySubjectId === context.identitySubjectId && item.tenantId === context.tenantId &&
			item.applicationId === context.applicationId && item.clientId === context.clientId &&
			item.consentedSessionId === sessionId && item.pendingEmailChallengeId === challengeId &&
			item.pendingEmailSessionId === sessionId);
		if (!binding) return false;
		binding.aliasEmail = email;
		binding.aliasVerifiedAt = verifiedAt;
		binding.aliasVerificationId = verificationId;
		delete binding.pendingEmailChallengeId;
		delete binding.pendingEmailSessionId;
		binding.updatedAt = verifiedAt;
		this.audit.push({ type: "EMAIL_VERIFIED", bindingId: binding.id, occurredAt: verifiedAt, verificationId });
		return true;
	}

	async revoke(context: SandboxAliasContext, revokedAt: number): Promise<boolean> {
		const binding = [...this.bindings.values()].find(item => item.status === "ACTIVE" &&
			item.identitySubjectId === context.identitySubjectId && item.tenantId === context.tenantId &&
			item.applicationId === context.applicationId && item.clientId === context.clientId);
		if (!binding) return false;
		binding.status = "REVOKED";
		delete binding.aliasEmail;
		delete binding.aliasVerifiedAt;
		delete binding.aliasVerificationId;
		delete binding.pendingEmailChallengeId;
		delete binding.pendingEmailSessionId;
		binding.updatedAt = revokedAt;
		this.audit.push({ type: "BINDING_REVOKED", bindingId: binding.id, occurredAt: revokedAt });
		return true;
	}
}