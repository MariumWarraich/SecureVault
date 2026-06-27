"""
SecureVault — Client GUI
Professional dark theme. All pages: Login, Register, ForgotPassword, Dashboard.

Forgot Password — SECURE 3-factor verification:
  Step 1: Username + Registered Email + Security Answer  →  all must match
  Step 2: Enter new password using the one-time token (10 min expiry)

No method names clash with tkinter internals (_register is avoided everywhere).
"""

import os
import threading
from tkinter import filedialog, messagebox
import customtkinter as ctk

from crypto_engine import encrypt_file, decrypt_file
from network import Conn

# ── Theme ─────────────────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG     = "#0d1117"
CARD   = "#161b22"
CARD2  = "#1c2128"
BORDER = "#30363d"
BLUE   = "#58a6ff"
BLUE2  = "#1f6feb"
GREEN  = "#3fb950"
RED    = "#f85149"
AMBER  = "#d29922"
TEXT   = "#e6edf3"
DIM    = "#8b949e"

F_HEAD = ("Segoe UI", 22, "bold")
F_MED  = ("Segoe UI", 13)
F_SM   = ("Segoe UI", 11)
F_XS   = ("Segoe UI", 9)
F_MONO = ("Consolas", 11)

SECURITY_QUESTIONS = [
    "What was the name of your first pet?",
    "What city were you born in?",
    "What was your childhood nickname?",
    "What is your mother's maiden name?",
    "What was the name of your first school?",
    "What was the make of your first car?",
    "What street did you grow up on?",
]

def fmt_size(n):
    n = n or 0
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


# ── Reusable components ───────────────────────────────────────────────────────
class Card(ctk.CTkFrame):
    def __init__(self, parent, **kw):
        super().__init__(parent, fg_color=CARD, corner_radius=14,
                         border_width=1, border_color=BORDER, **kw)

class PrimaryBtn(ctk.CTkButton):
    def __init__(self, parent, **kw):
        defaults = dict(height=44, corner_radius=8,
                        font=("Segoe UI", 13, "bold"),
                        fg_color=BLUE2, hover_color="#388bfd", text_color="white")
        defaults.update(kw)
        super().__init__(parent, **defaults)

class SecondaryBtn(ctk.CTkButton):
    def __init__(self, parent, **kw):
        defaults = dict(height=38, corner_radius=8, font=F_SM,
                        fg_color="transparent", border_width=1,
                        border_color=BORDER, text_color=DIM, hover_color=CARD2)
        defaults.update(kw)
        super().__init__(parent, **defaults)

class InputField(ctk.CTkEntry):
    def __init__(self, parent, **kw):
        defaults = dict(height=44, font=F_MED, corner_radius=8,
                        fg_color="#0d1117", border_color=BORDER,
                        text_color=TEXT, placeholder_text_color=DIM)
        defaults.update(kw)
        super().__init__(parent, **defaults)

class Label(ctk.CTkLabel):
    def __init__(self, parent, **kw):
        defaults = dict(font=F_SM, text_color=DIM, anchor="w")
        defaults.update(kw)
        super().__init__(parent, **defaults)

class StatusMsg(ctk.CTkLabel):
    """Non-conflicting status label — uses public configure(), not _register."""
    def __init__(self, parent, **kw):
        super().__init__(parent, text="", font=F_SM, text_color=DIM,
                         anchor="w", wraplength=360, **kw)
        self._after_id = None

    def show_ok(self, msg):
        self._set(f"✓  {msg}", GREEN)

    def show_err(self, msg):
        self._set(f"✗  {msg}", RED)

    def show_info(self, msg):
        self._set(f"ℹ  {msg}", BLUE)

    def show_warn(self, msg):
        self._set(f"⚠  {msg}", AMBER)

    def clear(self):
        self._set("", DIM)

    def _set(self, text, color):
        if self._after_id:
            try: self.after_cancel(self._after_id)
            except: pass
        self.configure(text=text, text_color=color)

class Divider(ctk.CTkFrame):
    def __init__(self, parent, **kw):
        super().__init__(parent, height=1, fg_color=BORDER, **kw)


# ── Root App ──────────────────────────────────────────────────────────────────
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SecureVault")
        self.geometry("980x680")
        self.minsize(800, 560)
        self.configure(fg_color=BG)

        # session state
        self.token  = None
        self.user   = None
        self.enc_pw = None

        self._page = None
        self.show_page(LoginPage)

    def show_page(self, PageClass, **kwargs):
        if self._page:
            self._page.destroy()
        self._page = PageClass(self, **kwargs)
        self._page.pack(fill="both", expand=True)

    def on_login_success(self, token, user, enc_pw):
        self.token, self.user, self.enc_pw = token, user, enc_pw
        self.show_page(DashboardPage)

    def logout(self):
        self.token = self.user = self.enc_pw = None
        self.show_page(LoginPage)


# ══════════════════════════════════════════════════════════════════════════════
#  LOGIN PAGE
# ══════════════════════════════════════════════════════════════════════════════
class LoginPage(ctk.CTkFrame):
    def __init__(self, app: App):
        super().__init__(app, fg_color=BG)
        self.app = app
        self._build()

    def _build(self):
        # ── left brand panel ───────────────────────────────────────────────
        left = ctk.CTkFrame(self, fg_color=CARD, corner_radius=0, width=310)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)

        ctk.CTkLabel(left, text="🔐", font=("Segoe UI", 58)).pack(pady=(70, 8))
        ctk.CTkLabel(left, text="SecureVault",
                     font=("Segoe UI", 25, "bold"), text_color=TEXT).pack()
        ctk.CTkLabel(left, text="End-to-End Encrypted Storage",
                     font=F_SM, text_color=DIM).pack(pady=(3, 32))

        for icon, feat in [
            ("🔒", "AES-256-GCM File Encryption"),
            ("🌐", "TLS 1.2+ Transport"),
            ("📌", "Certificate Pinning"),
            ("🔑", "PBKDF2 Key Derivation"),
            ("🛡", "MITM Tamper Detection"),
            ("🔐", "3-Factor Password Reset"),
            ("📋", "Full Audit Logging"),
        ]:
            row = ctk.CTkFrame(left, fg_color="transparent")
            row.pack(fill="x", padx=28, pady=3)
            ctk.CTkLabel(row, text=icon, font=F_SM, width=22).pack(side="left")
            ctk.CTkLabel(row, text=feat, font=F_SM, text_color=DIM).pack(side="left", padx=6)

        ctk.CTkLabel(left, text="InfoSec Project — VS Code / Kali Linux",
                     font=F_XS, text_color=BORDER).pack(side="bottom", pady=16)

        # ── right form ─────────────────────────────────────────────────────
        right = ctk.CTkFrame(self, fg_color=BG)
        right.pack(side="right", fill="both", expand=True)

        wrap = ctk.CTkFrame(right, fg_color="transparent")
        wrap.place(relx=.5, rely=.5, anchor="center")

        ctk.CTkLabel(wrap, text="Welcome back",
                     font=F_HEAD, text_color=TEXT).pack(pady=(0, 3))
        ctk.CTkLabel(wrap, text="Sign in to access your vault",
                     font=F_SM, text_color=DIM).pack(pady=(0, 26))

        card = Card(wrap, width=420)
        card.pack()
        f = ctk.CTkFrame(card, fg_color="transparent")
        f.pack(fill="x", padx=36, pady=30)

        Label(f, text="Username").pack(fill="x")
        self.u_field = InputField(f, placeholder_text="Enter username")
        self.u_field.pack(fill="x", pady=(3, 14))

        Label(f, text="Login Password").pack(fill="x")
        self.p_field = InputField(f, placeholder_text="Enter password", show="●")
        self.p_field.pack(fill="x", pady=(3, 14))

        Label(f, text="Encryption Password").pack(fill="x")
        ctk.CTkLabel(f, text="Used to encrypt/decrypt your files — never sent to server",
                     font=F_XS, text_color=DIM, anchor="w").pack(fill="x")
        self.e_field = InputField(f, placeholder_text="Your local encryption passphrase", show="●")
        self.e_field.pack(fill="x", pady=(3, 0))

        self.status = StatusMsg(f)
        self.status.pack(fill="x", pady=(10, 0))

        PrimaryBtn(f, text="Sign In  →", command=self.submit_login).pack(fill="x", pady=(10, 0))

        # links row
        lr = ctk.CTkFrame(wrap, fg_color="transparent")
        lr.pack(pady=14)
        ctk.CTkButton(lr, text="Create account", font=F_SM,
                      fg_color="transparent", text_color=BLUE, hover_color=BG,
                      command=lambda: self.app.show_page(RegisterPage)).pack(side="left")
        ctk.CTkLabel(lr, text=" · ", font=F_SM, text_color=DIM).pack(side="left")
        ctk.CTkButton(lr, text="Forgot password?", font=F_SM,
                      fg_color="transparent", text_color=DIM, hover_color=BG,
                      command=lambda: self.app.show_page(ForgotPasswordPage)).pack(side="left")

        self.p_field.bind("<Return>", lambda e: self.submit_login())
        self.e_field.bind("<Return>", lambda e: self.submit_login())

    def submit_login(self):
        u  = self.u_field.get().strip()
        p  = self.p_field.get()
        ep = self.e_field.get()
        if not (u and p and ep):
            return self.status.show_err("All three fields are required.")
        self.status.show_info("Connecting…")
        self.update()
        threading.Thread(target=self.run_login, args=(u, p, ep), daemon=True).start()

    def run_login(self, u, p, ep):
        try:
            with Conn() as s:
                s.send({"cmd": "login", "username": u, "password": p})
                r = s.recv()
            if r["status"] == "ok":
                self.after(0, lambda: self.app.on_login_success(r["token"], u, ep))
            else:
                m = r.get("msg", "Login failed.")
                self.after(0, lambda: self.status.show_err(m))
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: self.status.show_err(f"Error: {e}"))


# ══════════════════════════════════════════════════════════════════════════════
#  REGISTER PAGE
# ══════════════════════════════════════════════════════════════════════════════
class RegisterPage(ctk.CTkFrame):
    def __init__(self, app: App):
        super().__init__(app, fg_color=BG)
        self.app = app
        self._build()

    def _build(self):
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.place(relx=.5, rely=.5, anchor="center")

        ctk.CTkLabel(wrap, text="Create Account",
                     font=F_HEAD, text_color=TEXT).pack(pady=(0, 3))
        ctk.CTkLabel(wrap, text="Set up your secure vault account",
                     font=F_SM, text_color=DIM).pack(pady=(0, 22))

        card = Card(wrap, width=480)
        card.pack()
        f = ctk.CTkFrame(card, fg_color="transparent")
        f.pack(fill="x", padx=36, pady=28)

        # 2-column row for username / email
        row1 = ctk.CTkFrame(f, fg_color="transparent")
        row1.pack(fill="x")
        lc = ctk.CTkFrame(row1, fg_color="transparent")
        lc.pack(side="left", fill="x", expand=True, padx=(0, 8))
        rc = ctk.CTkFrame(row1, fg_color="transparent")
        rc.pack(side="right", fill="x", expand=True)

        Label(lc, text="Username").pack(fill="x")
        self.u_field = InputField(lc, placeholder_text="Choose a username")
        self.u_field.pack(fill="x", pady=(3, 12))

        Label(rc, text="Email").pack(fill="x")
        self.em_field = InputField(rc, placeholder_text="your@email.com")
        self.em_field.pack(fill="x", pady=(3, 12))

        # 2-column row for passwords
        row2 = ctk.CTkFrame(f, fg_color="transparent")
        row2.pack(fill="x")
        lc2 = ctk.CTkFrame(row2, fg_color="transparent")
        lc2.pack(side="left", fill="x", expand=True, padx=(0, 8))
        rc2 = ctk.CTkFrame(row2, fg_color="transparent")
        rc2.pack(side="right", fill="x", expand=True)

        Label(lc2, text="Password").pack(fill="x")
        self.p_field = InputField(lc2, placeholder_text="Min 8 characters", show="●")
        self.p_field.pack(fill="x", pady=(3, 12))

        Label(rc2, text="Confirm Password").pack(fill="x")
        self.p2_field = InputField(rc2, placeholder_text="Repeat password", show="●")
        self.p2_field.pack(fill="x", pady=(3, 12))

        Divider(f).pack(fill="x", pady=(0, 14))

        # Security question section
        ctk.CTkLabel(f, text="Security Question",
                     font=("Segoe UI", 11, "bold"), text_color=BLUE, anchor="w").pack(fill="x")
        ctk.CTkLabel(f, text="Used to verify your identity during password reset — keep the answer memorable",
                     font=F_XS, text_color=DIM, anchor="w").pack(fill="x", pady=(2, 8))

        Label(f, text="Choose a security question").pack(fill="x")
        self.sq_var = ctk.StringVar(value=SECURITY_QUESTIONS[0])
        self.sq_menu = ctk.CTkOptionMenu(
            f, variable=self.sq_var, values=SECURITY_QUESTIONS,
            height=42, corner_radius=8,
            fg_color="#0d1117", button_color=BLUE2, button_hover_color="#388bfd",
            text_color=TEXT, dropdown_fg_color=CARD, dropdown_hover_color=CARD2,
            font=F_SM
        )
        self.sq_menu.pack(fill="x", pady=(3, 10))

        Label(f, text="Your answer").pack(fill="x")
        self.sa_field = InputField(f, placeholder_text="Type your answer (case-insensitive)", show="●")
        self.sa_field.pack(fill="x", pady=(3, 0))
        ctk.CTkLabel(f, text="⚠  Remember this — required to reset your password",
                     font=F_XS, text_color=AMBER, anchor="w").pack(fill="x", pady=(4, 0))

        self.status = StatusMsg(f)
        self.status.pack(fill="x", pady=(12, 0))

        PrimaryBtn(f, text="Create Account", command=self.submit_register).pack(fill="x", pady=(10, 0))
        SecondaryBtn(f, text="← Back to Login",
                     command=lambda: self.app.show_page(LoginPage)).pack(fill="x", pady=(8, 0))

    def submit_register(self):
        u   = self.u_field.get().strip()
        em  = self.em_field.get().strip()
        pw  = self.p_field.get()
        pw2 = self.p2_field.get()
        sq  = self.sq_var.get().strip()
        sa  = self.sa_field.get().strip()

        if not all([u, em, pw, pw2, sq, sa]):
            return self.status.show_err("All fields are required.")
        if pw != pw2:
            return self.status.show_err("Passwords do not match.")
        if len(pw) < 8:
            return self.status.show_err("Password must be at least 8 characters.")
        if len(sa) < 2:
            return self.status.show_err("Security answer is too short.")

        self.status.show_info("Creating account…")
        threading.Thread(target=self.run_register, args=(u, em, pw, sq, sa), daemon=True).start()

    def run_register(self, u, em, pw, sq, sa):
        try:
            with Conn() as s:
                s.send({"cmd": "register", "username": u, "email": em,
                        "password": pw, "security_q": sq, "security_a": sa})
                r = s.recv()
            if r["status"] == "ok":
                self.after(0, lambda: self.status.show_ok("Account created! Redirecting…"))
                self.after(1600, lambda: self.app.show_page(LoginPage))
            else:
                m = r.get("msg", "Registration failed.")
                self.after(0, lambda: self.status.show_err(m))
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: self.status.show_err(e))


# ══════════════════════════════════════════════════════════════════════════════
#  FORGOT PASSWORD PAGE  (Secure 3-factor verification)
# ══════════════════════════════════════════════════════════════════════════════
class ForgotPasswordPage(ctk.CTkFrame):
    """
    Step 1 — User must provide:
              • Username
              • Registered email address
              • Security question answer
              ALL THREE must match the database record.
              Only then a one-time reset token (10 min) is issued.

    Step 2 — User sets a new password using that token.

    Security notes:
      • Vague error messages — attacker can't tell which field failed
      • Security answer is stored as PBKDF2 hash (not plaintext)
      • Token is single-use and time-limited
      • Email is checked with constant-time comparison
    """
    def __init__(self, app: App):
        super().__init__(app, fg_color=BG)
        self.app         = app
        self.reset_token = None
        self._build()

    def _build(self):
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.place(relx=.5, rely=.5, anchor="center")

        ctk.CTkLabel(wrap, text="Reset Your Password",
                     font=F_HEAD, text_color=TEXT).pack(pady=(0, 3))
        ctk.CTkLabel(wrap, text="Verify your identity — all three fields must match your account",
                     font=F_SM, text_color=DIM).pack(pady=(0, 22))

        card = Card(wrap, width=480)
        card.pack()
        f = ctk.CTkFrame(card, fg_color="transparent")
        f.pack(fill="x", padx=36, pady=28)

        # ── STEP 1 ────────────────────────────────────────────────────────
        step1_hdr = ctk.CTkFrame(f, fg_color=CARD2, corner_radius=8)
        step1_hdr.pack(fill="x", pady=(0, 14))
        ctk.CTkLabel(step1_hdr, text="  STEP 1 — Verify Identity",
                     font=("Segoe UI", 11, "bold"), text_color=BLUE,
                     anchor="w").pack(fill="x", padx=12, pady=8)

        ctk.CTkLabel(f,
                     text="All three fields must match exactly what you registered with.",
                     font=F_XS, text_color=AMBER, anchor="w").pack(fill="x", pady=(0, 12))

        Label(f, text="Username").pack(fill="x")
        self.u_field = InputField(f, placeholder_text="Your username")
        self.u_field.pack(fill="x", pady=(3, 10))

        Label(f, text="Registered Email Address").pack(fill="x")
        self.em_field = InputField(f, placeholder_text="The email you signed up with")
        self.em_field.pack(fill="x", pady=(3, 10))

        # security question — fetched from server after username is entered
        Label(f, text="Security Question").pack(fill="x")
        self.sq_label = ctk.CTkLabel(
            f, text="(Enter username above, then click 'Load Question')",
            font=F_SM, text_color=DIM, anchor="w",
            fg_color=CARD2, corner_radius=8
        )
        self.sq_label.pack(fill="x", pady=(3, 8), ipadx=10, ipady=8)

        load_row = ctk.CTkFrame(f, fg_color="transparent")
        load_row.pack(fill="x", pady=(0, 10))
        SecondaryBtn(load_row, text="Load My Security Question",
                     command=self.fetch_security_q).pack(side="left")
        self.load_status = ctk.CTkLabel(load_row, text="", font=F_XS,
                                        text_color=DIM)
        self.load_status.pack(side="left", padx=10)

        Label(f, text="Your Security Answer").pack(fill="x")
        self.sa_field = InputField(f, placeholder_text="Your answer (case-insensitive)", show="●")
        self.sa_field.pack(fill="x", pady=(3, 0))

        self.status1 = StatusMsg(f)
        self.status1.pack(fill="x", pady=(10, 0))

        PrimaryBtn(f, text="Verify My Identity  →",
                   command=self.submit_verify).pack(fill="x", pady=(10, 0))

        Divider(f).pack(fill="x", pady=18)

        # ── STEP 2 ────────────────────────────────────────────────────────
        step2_hdr = ctk.CTkFrame(f, fg_color=CARD2, corner_radius=8)
        step2_hdr.pack(fill="x", pady=(0, 14))
        ctk.CTkLabel(step2_hdr, text="  STEP 2 — Set New Password",
                     font=("Segoe UI", 11, "bold"), text_color=DIM,
                     anchor="w").pack(fill="x", padx=12, pady=8)

        self.step2_note = ctk.CTkLabel(
            f,
            text="Complete Step 1 first to unlock this section.",
            font=F_XS, text_color=DIM, anchor="w"
        )
        self.step2_note.pack(fill="x", pady=(0, 10))

        Label(f, text="New Password").pack(fill="x")
        self.np_field = InputField(f, placeholder_text="Min 8 characters", show="●",
                                   state="disabled")
        self.np_field.pack(fill="x", pady=(3, 10))

        Label(f, text="Confirm New Password").pack(fill="x")
        self.np2_field = InputField(f, placeholder_text="Repeat new password", show="●",
                                    state="disabled")
        self.np2_field.pack(fill="x", pady=(3, 0))

        self.status2 = StatusMsg(f)
        self.status2.pack(fill="x", pady=(10, 0))

        self.reset_btn = PrimaryBtn(f, text="Reset Password",
                                    command=self.submit_reset_password,
                                    state="disabled",
                                    fg_color=BORDER, hover_color=BORDER)
        self.reset_btn.pack(fill="x", pady=(10, 0))

        SecondaryBtn(f, text="← Back to Login",
                     command=lambda: self.app.show_page(LoginPage)).pack(fill="x", pady=(8, 0))

    def fetch_security_q(self):
        u = self.u_field.get().strip()
        if not u:
            self.load_status.configure(text="Enter username first.", text_color=RED)
            return
        self.load_status.configure(text="Loading…", text_color=BLUE)
        threading.Thread(target=self.run_fetch_q, args=(u,), daemon=True).start()

    def run_fetch_q(self, u):
        try:
            with Conn() as s:
                s.send({"cmd": "get_security_q", "username": u})
                r = s.recv()
            q = r.get("security_q", "")
            def upd():
                self.sq_label.configure(text=f"  {q}", text_color=TEXT)
                self.load_status.configure(text="✓ Loaded", text_color=GREEN)
            self.after(0, upd)
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: self.load_status.configure(text=f"Error: {e}", text_color=RED))

    def submit_verify(self):
        u  = self.u_field.get().strip()
        em = self.em_field.get().strip()
        sa = self.sa_field.get().strip()
        if not all([u, em, sa]):
            return self.status1.show_err("All three fields are required.")
        self.status1.show_info("Verifying identity…")
        threading.Thread(target=self.run_verify, args=(u, em, sa), daemon=True).start()

    def run_verify(self, u, em, sa):
        try:
            with Conn() as s:
                s.send({"cmd": "forgot_verify", "username": u, "email": em, "security_a": sa})
                r = s.recv()
            if r["status"] == "ok":
                self.reset_token = r["reset_token"]
                self.after(0, self.unlock_step2)
            else:
                m = r.get("msg", "Verification failed.")
                self.after(0, lambda: self.status1.show_err(m))
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: self.status1.show_err(e))

    def unlock_step2(self):
        self.status1.show_ok("Identity verified! Set your new password below.")
        # unlock step 2 UI
        self.np_field.configure(state="normal")
        self.np2_field.configure(state="normal")
        self.reset_btn.configure(state="normal", fg_color=BLUE2, hover_color="#388bfd")
        self.step2_note.configure(
            text="✓ Identity verified — token valid for 10 minutes. Set your new password now.",
            text_color=GREEN
        )

    def submit_reset_password(self):
        np  = self.np_field.get()
        np2 = self.np2_field.get()
        if not (np and np2):
            return self.status2.show_err("Both password fields are required.")
        if np != np2:
            return self.status2.show_err("Passwords do not match.")
        if len(np) < 8:
            return self.status2.show_err("Password must be at least 8 characters.")
        if not self.reset_token:
            return self.status2.show_err("No valid reset token. Complete Step 1 first.")
        self.status2.show_info("Resetting password…")
        threading.Thread(target=self.run_reset, args=(np,), daemon=True).start()

    def run_reset(self, np):
        try:
            with Conn() as s:
                s.send({"cmd": "reset_password",
                        "reset_token": self.reset_token,
                        "new_password": np})
                r = s.recv()
            if r["status"] == "ok":
                self.after(0, lambda: self.status2.show_ok("Password reset! Redirecting to login…"))
                self.after(2000, lambda: self.app.show_page(LoginPage))
            else:
                m = r.get("msg", "Reset failed.")
                self.after(0, lambda: self.status2.show_err(m))
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: self.status2.show_err(e))


# ══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD PAGE
# ══════════════════════════════════════════════════════════════════════════════
class DashboardPage(ctk.CTkFrame):
    def __init__(self, app: App):
        super().__init__(app, fg_color=BG)
        self.app   = app
        self.files = []
        self._build()
        self.load_files()

    def _build(self):
        # ── Sidebar ────────────────────────────────────────────────────────
        sb = ctk.CTkFrame(self, fg_color=CARD, corner_radius=0, width=240)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        ctk.CTkLabel(sb, text="🔐", font=("Segoe UI", 42)).pack(pady=(30, 5))
        ctk.CTkLabel(sb, text="SecureVault",
                     font=("Segoe UI", 17, "bold"), text_color=TEXT).pack()
        ctk.CTkLabel(sb, text=f"@{self.app.user}",
                     font=F_SM, text_color=BLUE).pack(pady=(3, 22))
        Divider(sb).pack(fill="x", padx=16)

        for icon_lbl, fn in [
            ("📁   My Files",    self.load_files),
            ("⬆    Upload File", self.start_upload),
            ("🔄   Refresh",     self.load_files),
        ]:
            ctk.CTkButton(
                sb, text=icon_lbl, font=F_SM, anchor="w", height=42,
                fg_color="transparent", text_color=DIM, hover_color=CARD2,
                command=fn
            ).pack(fill="x", padx=10, pady=2)

        Divider(sb).pack(fill="x", padx=16, pady=10)
        ctk.CTkLabel(sb, text="Encryption", font=F_XS, text_color=BORDER, anchor="w").pack(fill="x", padx=20)
        ctk.CTkLabel(sb, text="AES-256-GCM (client-side)", font=F_XS, text_color=DIM, anchor="w").pack(fill="x", padx=20)
        ctk.CTkLabel(sb, text="Transport", font=F_XS, text_color=BORDER, anchor="w").pack(fill="x", padx=20, pady=(8,0))
        ctk.CTkLabel(sb, text="TLS 1.2+  ·  Cert Pinned", font=F_XS, text_color=DIM, anchor="w").pack(fill="x", padx=20)

        ctk.CTkButton(
            sb, text="🚪   Logout", font=F_SM, anchor="w", height=42,
            fg_color="transparent", text_color=RED, hover_color=CARD2,
            command=self.app.logout
        ).pack(fill="x", padx=10, pady=2, side="bottom")

        # ── Main area ──────────────────────────────────────────────────────
        main = ctk.CTkFrame(self, fg_color=BG)
        main.pack(side="right", fill="both", expand=True)

        # header row
        hdr = ctk.CTkFrame(main, fg_color="transparent")
        hdr.pack(fill="x", padx=26, pady=(24, 0))
        ctk.CTkLabel(hdr, text="My Encrypted Files",
                     font=F_HEAD, text_color=TEXT).pack(side="left")
        PrimaryBtn(hdr, text="⬆  Upload File", width=148,
                   command=self.start_upload).pack(side="right")

        # status + progress
        self.status_lbl = StatusMsg(main)
        self.status_lbl.pack(fill="x", padx=26, pady=(6, 0))
        self.prog = ctk.CTkProgressBar(main, mode="indeterminate",
                                        fg_color=CARD, progress_color=BLUE2)

        # file table
        tbl = Card(main)
        tbl.pack(fill="both", expand=True, padx=26, pady=16)

        # column headers
        col_hdr = ctk.CTkFrame(tbl, fg_color="transparent")
        col_hdr.pack(fill="x", padx=18, pady=(14, 6))
        for col, w in [("Filename", 310), ("Size", 90), ("Uploaded", 185), ("", 120)]:
            ctk.CTkLabel(col_hdr, text=col,
                         font=("Segoe UI", 11, "bold"),
                         text_color=DIM, width=w, anchor="w").pack(side="left")
        Divider(tbl).pack(fill="x", padx=18)

        self.scroll = ctk.CTkScrollableFrame(tbl, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True, padx=10, pady=10)

    # ── File list ─────────────────────────────────────────────────────────────
    def load_files(self):
        self.status_lbl.show_info("Loading files…")
        threading.Thread(target=self.run_list, daemon=True).start()

    def run_list(self):
        try:
            with Conn() as s:
                s.send({"cmd": "list", "token": self.app.token})
                r = s.recv()
            if r["status"] == "ok":
                self.files = r["files"]
                self.after(0, self.render_files)
            else:
                m = r.get("msg", "Error")
                self.after(0, lambda: self.status_lbl.show_err(m))
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: self.status_lbl.show_err(f"Error: {e}"))

    def render_files(self):
        for w in self.scroll.winfo_children():
            w.destroy()
        if not self.files:
            ctk.CTkLabel(self.scroll,
                         text="No files yet — click ⬆ Upload File to get started.",
                         font=F_MED, text_color=DIM).pack(pady=50)
            self.status_lbl.show_ok("0 files")
            return
        self.status_lbl.show_ok(f"{len(self.files)} file(s) loaded")

        for i, fi in enumerate(self.files):
            bg = CARD if i % 2 == 0 else CARD2
            row = ctk.CTkFrame(self.scroll, fg_color=bg, corner_radius=8, height=46)
            row.pack(fill="x", pady=2)
            row.pack_propagate(False)

            inn = ctk.CTkFrame(row, fg_color="transparent")
            inn.pack(fill="both", expand=True, padx=14)

            ctk.CTkLabel(inn, text=f"📄  {fi['filename']}",
                         font=F_SM, text_color=TEXT, width=300, anchor="w").pack(side="left")
            ctk.CTkLabel(inn, text=fmt_size(fi["size"]),
                         font=F_MONO, text_color=DIM, width=82).pack(side="left")
            ctk.CTkLabel(inn, text=(fi["uploaded"] or "")[:16],
                         font=F_SM, text_color=DIM, width=175).pack(side="left")

            fid, fname = fi["id"], fi["filename"]
            ctk.CTkButton(
                inn, text="⬇  Download",
                font=("Segoe UI", 11), height=30, width=112,
                fg_color="transparent", border_width=1,
                border_color=BLUE2, text_color=BLUE, hover_color="#1f2d3d",
                command=lambda i=fid, n=fname: self.start_download(i, n)
            ).pack(side="right")

    # ── Upload ────────────────────────────────────────────────────────────────
    def start_upload(self):
        path = filedialog.askopenfilename(title="Select a file to upload securely")
        if not path:
            return
        fname = os.path.basename(path)
        size  = os.path.getsize(path)
        if size > 200 * 1024 * 1024:
            messagebox.showerror("Too Large", "Maximum file size is 200 MB.")
            return
        self.status_lbl.show_info(f"Encrypting '{fname}'…")
        self.prog_on()
        threading.Thread(target=self.run_upload, args=(path, fname), daemon=True).start()

    def run_upload(self, path, fname):
        try:
            with open(path, "rb") as f:
                data = f.read()
            enc = encrypt_file(data, self.app.enc_pw)
            self.after(0, lambda: self.status_lbl.show_info(f"Uploading {fmt_size(len(enc))}…"))
            with Conn() as s:
                s.send({"cmd": "upload", "token": self.app.token,
                        "filename": fname, "filesize": len(enc)})
                r = s.recv()
                if r.get("status") != "ready":
                    raise Exception(r.get("msg", "Server not ready"))
                s.send_raw(enc)
                r2 = s.recv()
            m = r2.get("msg", "Uploaded!")
            self.after(0, lambda: [self.prog_off(), self.status_lbl.show_ok(m), self.load_files()])
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: [self.prog_off(), self.status_lbl.show_err(f"Upload failed: {e}")])

    # ── Download ──────────────────────────────────────────────────────────────
    def start_download(self, fid, fname):
        save = filedialog.asksaveasfilename(initialfile=fname, title="Save decrypted file as…")
        if not save:
            return
        self.status_lbl.show_info(f"Downloading '{fname}'…")
        self.prog_on()
        threading.Thread(target=self.run_download, args=(fid, fname, save), daemon=True).start()

    def run_download(self, fid, fname, save):
        try:
            with Conn() as s:
                s.send({"cmd": "download", "token": self.app.token, "file_id": fid})
                meta = s.recv()
                if meta.get("status") != "ok":
                    raise Exception(meta.get("msg", "Access denied"))
                fsz = meta["filesize"]
                self.after(0, lambda: self.status_lbl.show_info(f"Receiving {fmt_size(fsz)}…"))
                s.send({"status": "ready"})
                enc = s.recv_raw(fsz)
            self.after(0, lambda: self.status_lbl.show_info("Decrypting locally…"))
            plain = decrypt_file(enc, self.app.enc_pw)
            with open(save, "wb") as f:
                f.write(plain)
            self.after(0, lambda: [self.prog_off(), self.status_lbl.show_ok(f"'{fname}' saved!")])
        except ValueError as ex:
            e = str(ex)
            self.after(0, lambda: [self.prog_off(), messagebox.showerror("Decryption Failed", e)])
        except Exception as ex:
            e = str(ex)
            self.after(0, lambda: [self.prog_off(), self.status_lbl.show_err(f"Download error: {e}")])

    # ── Progress bar ──────────────────────────────────────────────────────────
    def prog_on(self):
        self.prog.pack(fill="x", padx=26, pady=(0, 6))
        self.prog.start()

    def prog_off(self):
        self.prog.stop()
        self.prog.pack_forget()


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    App().mainloop()
