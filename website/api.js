// Shared helpers for talking to the Sentinel backend.
//
// The hosted site always uses its own origin. A local backend may serve the
// dashboard on a different port, while a static preview can use port 3000.

const hostedSite = location.hostname === "app.coinflipdefense.com";
const configuredApiBase = hostedSite ? "" :
	(window.SENTINEL_API_BASE ?? (location.port === "3000" ? "" : null));
let detectedApiBase;

function getApiBase() {
	if (configuredApiBase !== null) return configuredApiBase;
	detectedApiBase ??= fetch("/api/health")
		.then(async response => response.ok && (await response.json())?.service === "sentinel-backend"
			? "" : "http://localhost:3000")
		.catch(() => "http://localhost:3000");
	return detectedApiBase;
}

// fetch() wrapper: sends JSON, always includes the session cookie, and
// returns { ok, status, data } instead of throwing on HTTP errors.
async function api(path, { method = "GET", body, form } = {}) {
	const options = { method, credentials: "include", headers: {} };
	if (form !== undefined) {
		// FormData sets its own multipart Content-Type with the boundary.
		options.body = form;
	} else if (body !== undefined) {
		options.headers["Content-Type"] = "application/json";
		options.body = JSON.stringify(body);
	}
	try {
		const res = await fetch((await getApiBase()) + "/api" + path, options);
		const text = await res.text();
		let data = null;
		try { data = text ? JSON.parse(text) : null; } catch (_) { data = null; }
		return { ok: res.ok, status: res.status, data };
	} catch (_) {
		return { ok: false, status: 0, data: { error: "network", message: "Can't reach the server. Is the backend running?" } };
	}
}

const auth = {
	login: (username, password) => api("/auth/login", { method: "POST", body: { username, password } }),
	register: (username, password) => api("/auth/register", { method: "POST", body: { username, password } }),
	logout: () => api("/auth/logout", { method: "POST" }),
	// The signed-in user, or null for a guest (or if the server is down).
	async currentUser() {
		const res = await api("/auth/me");
		return res.ok && res.data ? res.data.user : null;
	},
};

// Scans (see backend/docs/api-contract.md). Each returns { ok, status, data }
// where data is the sample object: { sample_id, status, results[], ... }.
const scans = {
	submitFile(file) {
		const form = new FormData();
		form.append("file", file);
		return api("/samples", { method: "POST", form });
	},
	submitLink: (url) => api("/links", { method: "POST", body: { url } }),
	get: (id) => api("/samples/" + encodeURIComponent(id)),
	list: (limit = 20, offset = 0) => api("/samples?limit=" + encodeURIComponent(limit) + "&offset=" + encodeURIComponent(offset)),
};

function errorMessage(res, fallback) {
	return (res.data && res.data.message) || fallback;
}

const signatureCandidates = {
	list: (status, offset = 0) => api("/signature-candidates?limit=20&offset=" + offset + (status ? "&status=" + encodeURIComponent(status) : "")),
	get: (id, offset = 0) => api("/signature-candidates/" + encodeURIComponent(id) + "?limit=20&offset=" + offset),
	review: (id, action, reason, version) => api("/signature-candidates/" + encodeURIComponent(id) + "/review", {
		method: "POST", body: { action, reason, expected_version: version },
	}),
};

// Fills an element (the sidebar's #account box) with who is signed in and a
// log out / log in link. `loginPage` is the path to index.html from the page.
async function renderAccount(elementId, loginPage) {
	const box = document.getElementById(elementId);
	if (!box) return;
	const user = await auth.currentUser();
	box.textContent = "";

	const who = document.createElement("div");
	who.className = "account-name";
	const link = document.createElement("a");
	link.href = loginPage;

	if (user) {
		who.textContent = "Signed in as " + user.username;
		link.textContent = "Log out";
		link.addEventListener("click", async (e) => {
			e.preventDefault();
			await auth.logout();
			window.location.href = loginPage;
		});
	} else {
		who.textContent = "Guest";
		link.textContent = "Log in";
	}
	box.append(who, link);
	if (user && user.can_review_signatures) {
		const reviewLink = document.createElement("a");
		reviewLink.href = "signatures.html";
		reviewLink.textContent = "Signature review";
		if (location.pathname.endsWith("/signatures.html")) reviewLink.setAttribute("aria-current", "page");
		box.append(reviewLink);
	}
}
