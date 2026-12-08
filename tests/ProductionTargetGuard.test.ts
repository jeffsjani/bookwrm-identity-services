import { describe, expect, it } from "vitest";
import { assertApprovedProductionTarget, TUNNEL_ACKNOWLEDGEMENT } from "../scripts/production-target-guard.mjs";

const direct = (over: Record<string, string | undefined> = {}) => ({
	HAPI_APP_PROVISIONING_ACKNOWLEDGED: "true", HAPI_APP_PROVISIONING_TARGET: "https://id.hapiinc.com", OIDC_ISSUER: "https://id.hapiinc.com",
	DATABASE_URL: "postgres://u:p@db.railway.example:5432/railway?sslmode=require", HAPI_APP_PROVISIONING_DATABASE_HOST: "db.railway.example",
	HAPI_APP_PROVISIONING_DATABASE_PORT: "5432", HAPI_APP_PROVISIONING_DATABASE_NAME: "railway", HAPI_APP_PROVISIONING_DATABASE_SCHEMA: "public", ...over
});
const tunnel = (over: Record<string, string | undefined> = {}) => direct({
	HAPI_APP_PROVISIONING_TUNNEL_ACKNOWLEDGED: TUNNEL_ACKNOWLEDGEMENT, DATABASE_URL: "postgres://u:p@127.0.0.1:15432/railway?sslmode=disable",
	HAPI_APP_PROVISIONING_DATABASE_HOST: "127.0.0.1", HAPI_APP_PROVISIONING_DATABASE_PORT: "15432", ...over
});

describe("production target guard", () => {
	it("ordinary connections behave as before", () => {
		expect(assertApprovedProductionTarget(direct())).toMatchObject({ databaseName: "railway", databaseSchema: "public", privateTunnel: false });
		for (const url of ["postgres://u:p@127.0.0.1:5432/railway?sslmode=require", "postgres://u:p@localhost:5432/railway?sslmode=require",
			"postgres://u:p@db.railway.example:5432/railway?sslmode=disable", "postgres://u:p@db.railway.example:5432/railway", "postgres://u:p@staging-db.example:5432/railway?sslmode=require"]) {
			const host = new URL(url).hostname;
			expect(() => assertApprovedProductionTarget(direct({ DATABASE_URL: url, HAPI_APP_PROVISIONING_DATABASE_HOST: host }))).toThrow(/Execution refused/);
		}
		expect(() => assertApprovedProductionTarget(direct({ HAPI_APP_PROVISIONING_ACKNOWLEDGED: undefined }))).toThrow(/ACKNOWLEDGED/);
		expect(() => assertApprovedProductionTarget(direct({ OIDC_ISSUER: "https://id-staging.example" }))).toThrow(/OIDC_ISSUER/);
	});

	it("rejects loopback without the tunnel acknowledgment", () => {
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_TUNNEL_ACKNOWLEDGED: undefined, DATABASE_URL: "postgres://u:p@127.0.0.1:15432/railway?sslmode=require" }))).toThrow(/non-production or disposable/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_TUNNEL_ACKNOWLEDGED: undefined }))).toThrow(/sslmode/);
	});

	it.each(["true", "yes", "railway-private-ssh ", "RAILWAY-PRIVATE-SSH"])("rejects a non-exact tunnel acknowledgment %j", value => {
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_TUNNEL_ACKNOWLEDGED: value }))).toThrow(/TUNNEL_ACKNOWLEDGED/);
	});

	it("accepts a valid acknowledged loopback tunnel, with TLS required or (tunnel only) disabled", () => {
		expect(assertApprovedProductionTarget(tunnel())).toEqual({ databaseName: "railway", databaseSchema: "public", privateTunnel: true, sslmode: "disable" });
		expect(assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@localhost:15432/railway?sslmode=require", HAPI_APP_PROVISIONING_DATABASE_HOST: "localhost" })).sslmode).toBe("require");
		expect(assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@[::1]:15432/railway?sslmode=verify-full", HAPI_APP_PROVISIONING_DATABASE_HOST: "[::1]" })).privateTunnel).toBe(true);
	});

	it("rejects the tunnel exception for remote hosts and public proxies", () => {
		expect(() => assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@viaduct.proxy.rlwy.net:15432/railway?sslmode=disable", HAPI_APP_PROVISIONING_DATABASE_HOST: "viaduct.proxy.rlwy.net" }))).toThrow(/loopback/);
		expect(() => assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@10.0.0.5:15432/railway?sslmode=disable", HAPI_APP_PROVISIONING_DATABASE_HOST: "10.0.0.5" }))).toThrow(/loopback/);
		expect(() => assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@127.0.0.1.evil.example:15432/railway?sslmode=disable", HAPI_APP_PROVISIONING_DATABASE_HOST: "127.0.0.1.evil.example" }))).toThrow(/loopback/);
	});

	it("still enforces the approved port, database name, schema, host match, parameters and sslmode values in tunnel mode", () => {
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_DATABASE_PORT: "15433" }))).toThrow(/port/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_DATABASE_PORT: undefined }))).toThrow(/port/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_DATABASE_NAME: "other" }))).toThrow(/database name/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_DATABASE_SCHEMA: undefined }))).toThrow(/schema/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_DATABASE_HOST: "localhost" }))).toThrow(/host/);
		expect(() => assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@127.0.0.1:15432/railway?sslmode=prefer" }))).toThrow(/sslmode/);
		expect(() => assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@127.0.0.1:15432/railway?sslmode=disable&uselibpqcompat=true" }))).toThrow(/parameter/);
		expect(() => assertApprovedProductionTarget(tunnel({ DATABASE_URL: "postgres://u:p@127.0.0.1:15432/railway" }))).toThrow(/sslmode/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_ACKNOWLEDGED: undefined }))).toThrow(/ACKNOWLEDGED/);
		expect(() => assertApprovedProductionTarget(tunnel({ HAPI_APP_PROVISIONING_TARGET: "https://other.example" }))).toThrow(/TARGET/);
	});
});
