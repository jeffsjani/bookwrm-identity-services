import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const baseline = process.env.HAPI_RELEASE_BASELINE?.trim() || "9fd2f02c369a7159a36940a85d428a026f5e4a07";

function git(...args) {
	return execFileSync("git", args, { encoding: "utf8" }).trim();
}

const names = new Set();
try {
	for (const entry of git("diff", "--name-status", `${baseline}..HEAD`).split("\n").filter(Boolean)) {
		names.add(entry);
	}
} catch {
	// Keep the baseline comparison optional for uninitialized candidate branches.
}
for (const entry of git("diff", "--name-status", "--cached").split("\n").filter(Boolean)) {
	names.add(entry);
}
for (const entry of git("diff", "--name-status").split("\n").filter(Boolean)) {
	names.add(entry);
}

const ownerPattern = new RegExp([
	"jeff" + "jani",
	"jeff@" + "hapiinc",
	"jeff" + " Jani",
	"Alex " + "Morgan"
].join("|"), "i");
const credentialPattern = /(BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY|authorization:\s*bearer|postgres(?:ql)?:\/\/[^@\s]+:[^@\s]+@|redis:\/\/[^@\s]+:[^@\s]+@)/i;
const artifactExtension = /\.(zip|tar\.gz|tgz|pdf|png|jpe?g)$/i;
const transientPattern = /(^|\/)(recovery|evidence|visual|owner-review|screenshots?|captured?)(\/|$)/i;

const findings = [];
for (const entry of names) {
	const parts = entry.split("\t");
	const status = parts.shift();
	const path = parts.pop();
	if (!path) continue;
	if (status?.startsWith("A") || status?.startsWith("M")) {
		if (artifactExtension.test(path) || transientPattern.test(path)) {
			findings.push({ category: "private-or-generated-artifact", path });
		}
		if (/\.(ts|tsx|js|mjs|json|md|sql|html|txt|example|ya?ml)$/i.test(path)) {
			let content;
			try {
				content = readFileSync(path, "utf8");
			} catch {
				continue;
			}
			if (ownerPattern.test(content)) {
				findings.push({ category: "owner-identifying-fixture", path });
			}
			if (credentialPattern.test(content)) {
				findings.push({ category: "credential-or-authentication-material", path });
			}
		}
	}
}

if (findings.length) {
	console.error("Release hygiene findings:");
	for (const finding of findings) {
		console.error(`- ${finding.category}: ${finding.path}`);
	}
	process.exit(1);
}

console.log("Release hygiene PASS: no newly introduced owner fixtures, credentials or private/generated artifacts detected.");
