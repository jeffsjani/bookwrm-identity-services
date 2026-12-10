import { escapeHtml, renderHapiPage } from "../presentation/HapiPagePresentation.js";
import type { ElitePlusOwnershipPilotScope } from "../identity/ownershipProof/ElitePlusOwnershipProofComposition.js";

const BASE44_PAGE = "https://waves-elite-sync.base44.app/hapi-ownership-pilot";

const handoffScript = `(() => {
	const base44Page = new URL(${JSON.stringify(BASE44_PAGE)});
	const button = document.getElementById("link-accounts");
	const status = document.getElementById("link-status");
	const { applicationId, clientId } = button.dataset;
	let popup, transaction, timer, deadline;
	let phase = "idle";

	function notify(message) {
		popup.postMessage(message, base44Page.origin);
	}

	function finish(result, message) {
		phase = "done";
		clearInterval(timer);
		if (transaction && !popup.closed) {
			notify({ type: "hapi.eliteplus.ownership.result.v1", transactionId: transaction.transactionId, result });
		}
		transaction = undefined;
		status.textContent = message;
	}

	function post(path, body) {
		return fetch(path, {
			method: "POST", mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
			referrerPolicy: "same-origin", signal: AbortSignal.timeout(25000),
			headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
		});
	}

	window.addEventListener("message", async event => {
		if (!popup || event.origin !== base44Page.origin || event.source !== popup || !event.data) return;
		const { type, transactionId, proofCode } = event.data;
		if (phase === "waiting" && type === "hapi.eliteplus.ownership.ready.v1" && Date.now() < deadline) {
			phase = "starting";
			try {
				const response = await post("/account/application-links/start", { consent: true, applicationId, clientId });
				if (phase !== "starting") return;
				if (!response.ok) {
					finish("not_confirmed", "HAPI could not start the link. Ask your pilot operator before trying again.");
					return;
				}
				const value = await response.json();
				if (phase !== "starting") return;
				const { nonce, hapiSubject, audience, expiresAt } = value;
				const expiry = Date.parse(expiresAt);
				if (value.applicationId !== applicationId || value.clientId !== clientId ||
						typeof value.transactionId !== "string" || !value.transactionId ||
						typeof nonce !== "string" || typeof hapiSubject !== "string" ||
						audience !== "urn:hapi:application-account-link:complete" || !Number.isFinite(expiry) ||
						expiry <= Date.now() || Date.now() >= deadline || popup.closed) {
					finish("not_confirmed", "The linking request is no longer available. Ask your pilot operator.");
					return;
				}
				transaction = { transactionId: value.transactionId, nonce, hapiSubject, applicationId, clientId, audience, expiresAt };
				deadline = expiry;
				phase = "consent";
				notify({ type: "hapi.eliteplus.ownership.transaction.v1", transaction });
				status.textContent = "Review and confirm the link in the Elite+ window.";
			} catch {
				if (phase === "starting" || phase === "consent") {
					finish("not_confirmed", "HAPI could not start the link. Ask your pilot operator before trying again.");
				}
			}
			return;
		}
		if (phase !== "consent" || transactionId !== transaction.transactionId) return;
		if (type === "hapi.eliteplus.ownership.cancel.v1") {
			finish("cancelled", "Linking cancelled. No proof was submitted to HAPI.");
			return;
		}
		if (type !== "hapi.eliteplus.ownership.proof.v1" || typeof proofCode !== "string" ||
				proofCode.length !== 43 || /[^A-Za-z0-9_-]/.test(proofCode)) return;
		if (Date.now() >= deadline) {
			finish("expired", "The linking request expired. Ask your pilot operator to restart.");
			return;
		}
		phase = "completing";
		clearInterval(timer);
		status.textContent = "HAPI is verifying the Elite+ ownership proof.";
		try {
			const response = await post("/account/application-links/complete", { transactionId, ownershipProof: proofCode });
			const link = response.ok ? (await response.json()).link : undefined;
			if (link?.status === "active" && link.applicationId === applicationId &&
					link.identitySubjectId === transaction.hapiSubject) {
				finish("linked", "Your HAPI ID and Elite+ accounts are linked.");
				return;
			}
		} catch {
			// A lost completion response does not establish whether the proof was consumed.
		}
		finish("not_confirmed", "HAPI could not confirm the link. Ask your pilot operator to verify the result before retrying.");
	});

	button.addEventListener("click", () => {
		if (phase !== "idle") return;
		popup = window.open(base44Page.href, "_blank", "popup");
		if (!popup) {
			status.textContent = "Allow the Elite+ popup, then try again.";
			return;
		}
		phase = "waiting";
		button.disabled = true;
		deadline = Date.now() + 120000;
		status.textContent = "Waiting for your freshly authenticated Elite+ account.";
		timer = setInterval(() => {
			if (popup.closed) {
				finish("cancelled", "The Elite+ window closed. No proof was submitted to HAPI.");
			} else if (Date.now() >= deadline) {
				finish("expired", "The linking request expired. Ask your pilot operator to restart.");
			}
		}, 500);
	});
	button.disabled = false;
})();`;

export function elitePlusOwnershipPilotPage(scope: Pick<ElitePlusOwnershipPilotScope, "applicationId" | "clientId">) {
	const title = "Link your HAPI ID and Elite+ accounts";
	return renderHapiPage({
		title, heading: title, connectSelf: true, universal: true,
		body: `<p>You have verified your HAPI ID. Sign in again to your approved Elite+ account separately, then return here.</p>
<p>Continue only if you want to link these two existing accounts. This does not sign you in to Elite+ or change your membership or subscription.</p>
<button id="link-accounts" type="button" disabled data-application-id="${escapeHtml(scope.applicationId)}"
	data-client-id="${escapeHtml(scope.clientId)}">I agree - link my HAPI ID and Elite+ accounts</button>
<p id="link-status" role="status"></p><noscript>JavaScript is required for this private linking step.</noscript>`,
		script: handoffScript
	});
}
