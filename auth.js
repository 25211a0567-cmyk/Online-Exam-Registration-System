(() => {
  "use strict";
  const API = "/api";
  function readCookie(name) {
    const prefix = name + "=";
    const item = document.cookie.split(";").map(v => v.trim()).find(v => v.startsWith(prefix));
    return item ? decodeURIComponent(item.slice(prefix.length)) : "";
  }
  async function csrf() {
    const response = await fetch(API + "/csrf", { credentials: "same-origin" });
    if (!response.ok) throw new Error("Unable to start a secure session. Refresh and try again.");
    const data = await response.json();
    return data.csrfToken || readCookie("examease_csrf");
  }
  async function request(path, payload, method = "POST") {
    const headers = { "Content-Type": "application/json" };
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) headers["X-CSRF-Token"] = await csrf();
    const response = await fetch(API + path, { method, headers, credentials: "same-origin", body: payload === undefined ? undefined : JSON.stringify(payload) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.message || "Request failed. Please try again.");
    return data;
  }
  const login = document.getElementById("loginForm");
  if (login) {
    const params = new URLSearchParams(window.location.search);
    const identifier = login.elements.identifier;
    const message = document.getElementById("error");
    if (params.get("registered") === "1") {
      if (identifier && params.get("identifier")) identifier.value = params.get("identifier");
      message.textContent = "Account created. Check your email (or the server terminal in local development) and verify it before signing in.";
      message.classList.add("auth-success");
    }
    login.addEventListener("submit", async event => {
      event.preventDefault(); message.textContent = ""; message.classList.remove("auth-success");
      const submit = login.querySelector('button[type="submit"]'), originalText = submit.textContent;
      submit.disabled = true; submit.textContent = "Signing in…";
      try {
        const result = await request("/auth/login", Object.fromEntries(new FormData(login)));
        window.location.href = result.user.role === "admin" ? "admin.html" : "index.html";
      } catch (err) { message.textContent = err.message; }
      finally { submit.disabled = false; submit.textContent = originalText; }
    });
  }
  const signup = document.getElementById("signupForm");
  if (signup) signup.addEventListener("submit", async event => {
    event.preventDefault(); const message = document.getElementById("error"); message.textContent = "";
    const submit = signup.querySelector('button[type="submit"]'), originalText = submit.textContent;
    submit.disabled = true; submit.textContent = "Creating account…";
    try {
      const data = Object.fromEntries(new FormData(signup)); await request("/auth/register", data);
      window.location.href = "login.html?registered=1&identifier=" + encodeURIComponent(data.studentId);
    } catch (err) { message.textContent = err.message; }
    finally { submit.disabled = false; submit.textContent = originalText; }
  });
  const forgot = document.getElementById("forgotForm");
  if (forgot) forgot.addEventListener("submit", async event => {
    event.preventDefault(); const message = document.getElementById("error"); message.textContent = "Sending request…";
    try { const result = await request("/password/forgot", { email: forgot.elements.email.value }); message.textContent = result.message; }
    catch (err) { message.textContent = err.message; }
  });
  const reset = document.getElementById("resetForm");
  if (reset) reset.addEventListener("submit", async event => {
    event.preventDefault(); const message = document.getElementById("error");
    const params = new URLSearchParams(location.search), token = params.get("token") || "";
    const password = reset.elements.password.value, confirm = reset.elements.confirmPassword.value;
    if (password !== confirm) { message.textContent = "Passwords do not match."; return; }
    try { const result = await request("/password/reset", { token, password }); message.textContent = result.message; reset.reset(); setTimeout(() => location.href = "login.html", 1800); }
    catch (err) { message.textContent = err.message; }
  });
  const verify = document.getElementById("verifyEmail");
  if (verify) {
    const token = new URLSearchParams(location.search).get("token") || "";
    const message = document.getElementById("error");
    if (!token) message.textContent = "Verification token is missing.";
    else request("/auth/verify-email", { token }).then(result => { message.textContent = result.message; message.classList.add("auth-success"); }).catch(err => { message.textContent = err.message; });
  }
})();
