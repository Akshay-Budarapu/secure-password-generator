"""Tkinter GUI for Secure Password Generator (KeyVault — Private Password Studio)."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from secure_password_generator.config import (
    APP_SUBTITLE,
    APP_TITLE,
    APP_VERSION,
    AUTHOR,
    COPYRIGHT_LINE,
    DEFAULT_AUTO_CLEAR_SECONDS,
    GITHUB_PROFILE_URL,
    ICON_PATH,
)
from secure_password_generator.core.clipboard import SafeClipboardManager
from secure_password_generator.core.generator import (
    ALLOWED_SEPARATORS,
    MAX_BATCH,
    MAX_LENGTH,
    MIN_BATCH,
    MIN_LENGTH,
    PassphraseOptions,
    PasswordOptions,
    estimate_passphrase_entropy_bits,
    estimate_strength,
    generate_batch,
    generate_hex_token,
    generate_passphrase,
    generate_pin,
    generate_urlsafe_token,
)
from secure_password_generator.core.validators import parse_positive_int
from secure_password_generator.ui.components import ActionButton, AppHeader, CardFrame, StatusBanner
from secure_password_generator.ui.theme import FONTS, PALETTE, apply_ttk_theme, center_window


class PasswordGeneratorApp:
    """Privacy-first CSPRNG password & passphrase workstation with safe clipboard lifecycle."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_TITLE} — {APP_SUBTITLE}")
        self.root.minsize(820, 700)
        apply_ttk_theme(self.root)
        center_window(self.root, 880, 750)
        self._load_window_icon()

        self.clipboard = SafeClipboardManager(self.root)
        self.mode_var = tk.StringVar(value="password")  # "password" | "passphrase"
        self.length_var = tk.IntVar(value=16)
        self.count_var = tk.StringVar(value="1")
        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        self.exclude_ambiguous_var = tk.BooleanVar(value=False)
        self.excluded_chars_var = tk.StringVar(value="")

        # Passphrase controls
        self.word_count_var = tk.StringVar(value="5")
        self.separator_var = tk.StringVar(value="-")
        self.capitalize_var = tk.BooleanVar(value=False)
        self.append_number_var = tk.BooleanVar(value=False)

        # Privacy controls (masked by default; auto-clear opt-in enabled)
        self.show_password_var = tk.BooleanVar(value=False)
        self.auto_clear_var = tk.BooleanVar(value=True)
        self.current_secrets: list[str] = []
        self._auto_clear_job: str | None = None

        self._build_ui()
        self._bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _bind_shortcuts(self) -> None:
        self.root.bind("<Control-g>", lambda _e: self._generate())
        self.root.bind("<Control-G>", lambda _e: self._generate())
        self.root.bind("<Control-l>", lambda _e: self._clear_output())
        self.root.bind("<Control-L>", lambda _e: self._clear_output())

    def _set_single_secret_output(self, secret: str, status_msg: str) -> None:
        self.current_secrets = [secret]
        self._render_output()
        self.output_listbox.selection_set(0)
        rep = estimate_strength(secret)
        self.strength_bar.configure(value=rep.score)
        self.strength_label.configure(text=f"{rep.label} (~{rep.entropy_bits} bits)")
        self.recommendations_label.configure(text="\n".join(f"• {r}" for r in rep.recommendations))
        self._schedule_auto_clear()
        self.status_banner.set_status(status_msg, "success")

    def _generate_pin(self) -> None:
        self._set_single_secret_output(generate_pin(6), "Generated 6-digit CSPRNG PIN (masked by default).")

    def _generate_api_hex(self) -> None:
        self._set_single_secret_output(generate_hex_token(32), "Generated 256-bit hex API key (masked by default).")

    def _generate_url_token(self) -> None:
        self._set_single_secret_output(generate_urlsafe_token(24), "Generated 192-bit URL-safe token (masked by default).")

    def _load_window_icon(self) -> None:
        if ICON_PATH.is_file():
            try:
                self._icon_img = tk.PhotoImage(file=str(ICON_PATH))
                self.root.iconphoto(False, self._icon_img)
            except Exception:
                pass

    def _build_ui(self) -> None:
        container = tk.Frame(self.root, bg=PALETTE.bg)
        container.pack(fill="both", expand=True, padx=22, pady=16)

        header_row = tk.Frame(container, bg=PALETTE.bg)
        header_row.pack(fill="x", pady=(0, 12))
        AppHeader(
            header_row,
            title=APP_TITLE,
            subtitle=f"{APP_SUBTITLE} — OS CSPRNG via Python's secrets module. Offline-only; zero persistence.",
            badge=f"v{APP_VERSION} | CSPRNG",
        ).pack(side="left", fill="x", expand=True)

        top_btns = tk.Frame(header_row, bg=PALETTE.bg)
        top_btns.pack(side="right", anchor="n")
        ActionButton(top_btns, "Privacy Model", command=self._show_privacy_model, variant="subtle", padx=10, pady=5).pack(side="left", padx=(0, 6))
        ActionButton(top_btns, "About", command=self._show_about, variant="subtle", padx=10, pady=5).pack(side="left")

        # Mode switcher
        mode_row = tk.Frame(container, bg=PALETTE.bg)
        mode_row.pack(fill="x", pady=(0, 10))
        self.btn_mode_pw = ActionButton(
            mode_row,
            "Random Password Mode",
            command=lambda: self._switch_mode("password"),
            variant="primary",
            padx=14,
            pady=6,
        )
        self.btn_mode_pw.pack(side="left", padx=(0, 8))
        self.btn_mode_pp = ActionButton(
            mode_row,
            "Passphrase Mode (256-Word List)",
            command=lambda: self._switch_mode("passphrase"),
            variant="subtle",
            padx=14,
            pady=6,
        )
        self.btn_mode_pp.pack(side="left")

        tk.Checkbutton(
            mode_row,
            text=f"Auto-clear display ({DEFAULT_AUTO_CLEAR_SECONDS}s)",
            variable=self.auto_clear_var,
            bg=PALETTE.bg,
            fg=PALETTE.text_secondary,
            selectcolor=PALETTE.bg_secondary,
            activebackground=PALETTE.bg,
            activeforeground=PALETTE.text,
            font=FONTS["caption"],
        ).pack(side="right")

        # Options container
        self.options_holder = tk.Frame(container, bg=PALETTE.bg)
        self.options_holder.pack(fill="x", pady=(0, 10))
        self._build_password_options_card()
        self._build_passphrase_options_card()

        # Action bar
        act_card = CardFrame(container, padding=12)
        act_card.pack(fill="x", pady=(0, 10))
        action_row = act_card.inner
        ActionButton(action_row, "Generate [Ctrl+G]", command=self._generate, variant="primary", padx=14, pady=7).pack(side="left", padx=(0, 6))
        ActionButton(action_row, "PIN (6)", command=self._generate_pin, variant="subtle", padx=10, pady=7).pack(side="left", padx=(0, 6))
        ActionButton(action_row, "API Hex", command=self._generate_api_hex, variant="subtle", padx=10, pady=7).pack(side="left", padx=(0, 6))
        ActionButton(action_row, "URL Token", command=self._generate_url_token, variant="subtle", padx=10, pady=7).pack(side="left", padx=(0, 8))
        ActionButton(action_row, "Copy Selected", command=self._copy_selected, variant="secondary", padx=12, pady=7).pack(side="left", padx=(0, 6))
        ActionButton(action_row, "Clear Clipboard", command=self._clear_clipboard, variant="subtle", padx=10, pady=7).pack(side="left", padx=(0, 6))
        ActionButton(action_row, "Clear Output", command=self._clear_output, variant="danger", padx=10, pady=7).pack(side="left")

        tk.Checkbutton(
            action_row,
            text="Reveal Output",
            variable=self.show_password_var,
            command=self._render_output,
            bg=PALETTE.surface,
            fg=PALETTE.text_secondary,
            selectcolor=PALETTE.bg_secondary,
            activebackground=PALETTE.surface,
            activeforeground=PALETTE.text,
            font=FONTS["body"],
        ).pack(side="right")

        # Output list (supports one-at-a-time selection & copy for batches)
        out_card = CardFrame(container, padding=12)
        out_card.pack(fill="x", pady=(0, 10))
        tk.Label(
            out_card.inner,
            text="GENERATED OUTPUT (MASKED BY DEFAULT • SELECT ONE ITEM TO COPY)",
            bg=PALETTE.surface,
            fg=PALETTE.text_muted,
            font=FONTS["badge"],
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        self.output_listbox = tk.Listbox(
            out_card.inner,
            height=5,
            bg=PALETTE.bg_secondary,
            fg=PALETTE.accent,
            selectbackground=PALETTE.accent_secondary,
            selectforeground=PALETTE.text,
            font=FONTS["mono_lg"],
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE.border,
        )
        self.output_listbox.pack(fill="x")

        # Strength estimate card
        strength_card = CardFrame(container, padding=12)
        strength_card.pack(fill="both", expand=True, pady=(0, 8))
        top_s = tk.Frame(strength_card.inner, bg=PALETTE.surface)
        top_s.pack(fill="x", pady=(0, 6))
        tk.Label(top_s, text="THEORETICAL STRENGTH ESTIMATE (SEPARATE FROM GENERATION)", bg=PALETTE.surface, fg=PALETTE.text_muted, font=FONTS["badge"]).pack(side="left")
        self.strength_label = tk.Label(top_s, text="Empty", bg=PALETTE.surface, fg=PALETTE.text_muted, font=FONTS["body_bold"])
        self.strength_label.pack(side="right")

        self.strength_bar = ttk.Progressbar(strength_card.inner, maximum=100, value=0)
        self.strength_bar.pack(fill="x", pady=(0, 8))

        self.recommendations_label = tk.Label(
            strength_card.inner,
            text="• Click Generate to create a credential. Nothing is stored or transmitted.",
            bg=PALETTE.surface,
            fg=PALETTE.text_secondary,
            font=FONTS["body"],
            anchor="w",
            justify="left",
            wraplength=800,
        )
        self.recommendations_label.pack(fill="x", pady=(0, 6))

        self.uncertainty_label = tk.Label(
            strength_card.inner,
            text="Note: Entropy bits are a rough theoretical estimate, not a guaranteed cracking time.",
            bg=PALETTE.surface,
            fg=PALETTE.text_muted,
            font=FONTS["caption"],
            anchor="w",
            justify="left",
            wraplength=800,
        )
        self.uncertainty_label.pack(fill="x")

        self.status_banner = StatusBanner(container, "Ready. Secrets are generated locally on demand and cleared on exit.")
        self.status_banner.pack(fill="x")

    def _build_password_options_card(self) -> None:
        self.pw_card = CardFrame(self.options_holder, padding=12)
        self.pw_card.pack(fill="x")

        len_row = tk.Frame(self.pw_card.inner, bg=PALETTE.surface)
        len_row.pack(fill="x", pady=(0, 8))
        tk.Label(len_row, text="Length:", bg=PALETTE.surface, fg=PALETTE.text, font=FONTS["body_bold"]).pack(side="left")
        self.length_display = tk.Label(len_row, text="16", bg=PALETTE.surface, fg=PALETTE.accent, font=FONTS["mono_lg"], width=4)
        self.length_display.pack(side="left", padx=(6, 10))
        tk.Scale(
            len_row,
            from_=MIN_LENGTH,
            to=64,
            orient="horizontal",
            variable=self.length_var,
            showvalue=False,
            bg=PALETTE.surface,
            fg=PALETTE.text,
            troughcolor=PALETTE.bg_secondary,
            activebackground=PALETTE.accent,
            highlightthickness=0,
            command=lambda val: self.length_display.configure(text=str(int(float(val)))),
        ).pack(side="left", fill="x", expand=True, padx=(0, 12))

        tk.Label(len_row, text=f"Batch ({MIN_BATCH}-{MAX_BATCH}):", bg=PALETTE.surface, fg=PALETTE.text_secondary, font=FONTS["body_bold"]).pack(side="left", padx=(0, 6))
        tk.Spinbox(
            len_row,
            from_=MIN_BATCH,
            to=MAX_BATCH,
            textvariable=self.count_var,
            width=4,
            bg=PALETTE.bg_secondary,
            fg=PALETTE.text,
            buttonbackground=PALETTE.surface,
            relief="flat",
            font=FONTS["body"],
        ).pack(side="left")

        chk_row = tk.Frame(self.pw_card.inner, bg=PALETTE.surface)
        chk_row.pack(fill="x", pady=(0, 8))
        for label, var in (
            ("Uppercase (A-Z)", self.upper_var),
            ("Lowercase (a-z)", self.lower_var),
            ("Digits (0-9)", self.digits_var),
            ("Symbols (!@#)", self.symbols_var),
            ("Exclude Ambiguous (Il1O0)", self.exclude_ambiguous_var),
        ):
            tk.Checkbutton(
                chk_row,
                text=label,
                variable=var,
                bg=PALETTE.surface,
                fg=PALETTE.text,
                selectcolor=PALETTE.bg_secondary,
                activebackground=PALETTE.surface,
                activeforeground=PALETTE.text,
                font=FONTS["caption"],
            ).pack(side="left", padx=(0, 10))

        excl_row = tk.Frame(self.pw_card.inner, bg=PALETTE.surface)
        excl_row.pack(fill="x")
        tk.Label(excl_row, text="Custom Exclude Chars (optional):", bg=PALETTE.surface, fg=PALETTE.text_secondary, font=FONTS["caption"]).pack(side="left", padx=(0, 8))
        tk.Entry(
            excl_row,
            textvariable=self.excluded_chars_var,
            bg=PALETTE.bg_secondary,
            fg=PALETTE.text,
            insertbackground=PALETTE.accent,
            relief="flat",
            font=FONTS["mono"],
            width=26,
        ).pack(side="left", ipady=3)

    def _build_passphrase_options_card(self) -> None:
        self.pp_card = CardFrame(self.options_holder, padding=12)
        row = self.pp_card.inner

        tk.Label(row, text="Words (3-12):", bg=PALETTE.surface, fg=PALETTE.text_secondary, font=FONTS["body_bold"]).pack(side="left", padx=(0, 6))
        tk.Spinbox(row, from_=3, to=12, textvariable=self.word_count_var, width=4, bg=PALETTE.bg_secondary, fg=PALETTE.text, relief="flat").pack(side="left", padx=(0, 12))

        tk.Label(row, text="Separator:", bg=PALETTE.surface, fg=PALETTE.text_secondary, font=FONTS["body_bold"]).pack(side="left", padx=(0, 6))
        ttk.Combobox(row, textvariable=self.separator_var, values=ALLOWED_SEPARATORS, state="readonly", width=4).pack(side="left", padx=(0, 12))

        tk.Checkbutton(row, text="Capitalize", variable=self.capitalize_var, bg=PALETTE.surface, fg=PALETTE.text, selectcolor=PALETTE.bg_secondary, font=FONTS["caption"]).pack(side="left", padx=(0, 10))
        tk.Checkbutton(row, text="Append 2-digit number", variable=self.append_number_var, bg=PALETTE.surface, fg=PALETTE.text, selectcolor=PALETTE.bg_secondary, font=FONTS["caption"]).pack(side="left")

    def _switch_mode(self, mode: str) -> None:
        if mode == self.mode_var.get():
            return
        self.mode_var.set(mode)
        self._clear_output(silent=True)
        if mode == "passphrase":
            self.pw_card.pack_forget()
            self.pp_card.pack(fill="x")
            self.btn_mode_pw.configure(bg=PALETTE.bg_secondary, fg=PALETTE.text)
            self.btn_mode_pp.configure(bg=PALETTE.accent, fg=PALETTE.button_text)
            self.status_banner.set_status("Passphrase Mode active (256-word local list; 8.0 bits/word).", "info")
        else:
            self.pp_card.pack_forget()
            self.pw_card.pack(fill="x")
            self.btn_mode_pw.configure(bg=PALETTE.accent, fg=PALETTE.button_text)
            self.btn_mode_pp.configure(bg=PALETTE.bg_secondary, fg=PALETTE.text)
            self.status_banner.set_status("Random Password Mode active.", "info")

    def _cancel_auto_clear(self) -> None:
        if self._auto_clear_job is not None:
            try:
                self.root.after_cancel(self._auto_clear_job)
            except Exception:
                pass
            self._auto_clear_job = None

    def _arm_auto_clear(self) -> None:
        self._cancel_auto_clear()
        if self.auto_clear_var.get() and self.current_secrets:
            self._auto_clear_job = self.root.after(
                DEFAULT_AUTO_CLEAR_SECONDS * 1000,
                lambda: self._clear_output(reason="Auto-cleared display after inactivity."),
            )

    def _generate(self) -> None:
        try:
            if self.mode_var.get() == "passphrase":
                wc = parse_positive_int(self.word_count_var.get(), "Word count", min_value=3, max_value=12)
                opts_pp = PassphraseOptions(
                    word_count=wc,
                    separator=self.separator_var.get(),
                    capitalize_words=self.capitalize_var.get(),
                    append_number=self.append_number_var.get(),
                )
                self.current_secrets = [generate_passphrase(opts_pp)]
                bits = estimate_passphrase_entropy_bits(opts_pp)
                self._render_output()
                label = "Weak" if bits < 40 else ("Fair" if bits < 60 else "Strong")
                self.strength_label.configure(text=f"{label} (~{bits} bits from 256-word list)", fg=PALETTE.accent)
                self.strength_bar.configure(value=min(100, int(bits)))
                self.recommendations_label.configure(
                    text="• 256-word list gives 8.0 bits/word. Use 6+ words for higher offline resistance."
                )
                self.status_banner.set_status("Generated passphrase locally (masked until revealed).", "success")
            else:
                count = parse_positive_int(self.count_var.get(), "Batch count", min_value=MIN_BATCH, max_value=MAX_BATCH)
                length = parse_positive_int(self.length_var.get(), "Password length", min_value=MIN_LENGTH, max_value=MAX_LENGTH)
                options = PasswordOptions(
                    length=length,
                    use_uppercase=self.upper_var.get(),
                    use_lowercase=self.lower_var.get(),
                    use_digits=self.digits_var.get(),
                    use_symbols=self.symbols_var.get(),
                    exclude_ambiguous=self.exclude_ambiguous_var.get(),
                    excluded_chars=self.excluded_chars_var.get(),
                )
                self.current_secrets = generate_batch(options, count=count)
                self._render_output()
                report = estimate_strength(self.current_secrets[0])
                color = {
                    "Weak": PALETTE.error,
                    "Fair": PALETTE.warning,
                    "Strong": PALETTE.accent,
                    "Very Strong": PALETTE.success,
                }.get(report.label, PALETTE.text_secondary)
                self.strength_label.configure(text=f"{report.label} (~{report.entropy_bits} bits)", fg=color)
                self.strength_bar.configure(value=report.score)
                self.recommendations_label.configure(text="\n".join(f"• {r}" for r in report.recommendations))
                self.uncertainty_label.configure(text=report.uncertainty_note)
                self.status_banner.set_status(
                    f"Generated {len(self.current_secrets)} credential(s) locally.",
                    "success",
                )
        except ValueError as exc:
            self.status_banner.set_status(str(exc), "error")
            return

        self._arm_auto_clear()

    def _render_output(self) -> None:
        sel = self.output_listbox.curselection()
        selected_idx = sel[0] if sel else 0
        self.output_listbox.delete(0, "end")
        for idx, secret in enumerate(self.current_secrets, start=1):
            shown = secret if self.show_password_var.get() else "•" * min(len(secret), 24)
            prefix = f"{idx:02d}. " if len(self.current_secrets) > 1 else ""
            self.output_listbox.insert("end", f"{prefix}{shown}")
        if self.current_secrets:
            self.output_listbox.selection_set(min(selected_idx, len(self.current_secrets) - 1))

    def _copy_selected(self) -> None:
        if not self.current_secrets:
            self.status_banner.set_status("Nothing to copy. Generate a credential first.", "warning")
            return
        sel = self.output_listbox.curselection()
        idx = sel[0] if sel else 0
        ok, msg = self.clipboard.copy(self.current_secrets[idx])
        self.root.update_idletasks()
        self.status_banner.set_status(msg, "success" if ok else "warning")
        self._arm_auto_clear()

    def _clear_clipboard(self) -> None:
        ok, msg = self.clipboard.clear_if_unchanged()
        self.status_banner.set_status(msg, "info" if ok else "warning")

    def _clear_output(self, silent: bool = False, reason: str = "Cleared generated output.") -> None:
        self._cancel_auto_clear()
        self.current_secrets.clear()
        self.output_listbox.delete(0, "end")
        self.strength_label.configure(text="Empty", fg=PALETTE.text_muted)
        self.strength_bar.configure(value=0)
        self.recommendations_label.configure(text="• Generate a credential to view strength guidance.")
        if not silent:
            self.status_banner.set_status(reason, "info")

    def _show_privacy_model(self) -> None:
        messagebox.showinfo(
            "Privacy & Security Model",
            (
                "WHAT THIS APP DOES:\n"
                "• Generates credentials locally using Python's OS-backed `secrets` CSPRNG.\n"
                "• Masks output by default, clears display on close, and conditionally clears clipboard.\n\n"
                "WHAT THIS APP NEVER DOES:\n"
                "• Never saves passwords to disk, SQLite, logs, or history files.\n"
                "• Never makes network requests, cloud syncs, or telemetry calls.\n\n"
                "HONEST PLATFORM LIMITATIONS:\n"
                "• Python strings are immutable and cannot be guaranteed zeroized in RAM.\n"
                "• OS clipboard history tools (e.g., Windows Clipboard History) may retain copied text."
            ),
        )

    def _show_about(self) -> None:
        messagebox.showinfo(
            f"About {APP_TITLE}",
            (
                f"{APP_TITLE} — {APP_SUBTITLE}\n"
                f"Version: {APP_VERSION}\n"
                f"Author: {AUTHOR}\n"
                f"GitHub: {GITHUB_PROFILE_URL}\n"
                f"{COPYRIGHT_LINE}"
            ),
        )

    def _on_close(self) -> None:
        self._cancel_auto_clear()
        self.current_secrets.clear()
        self.clipboard.clear_if_unchanged()
        self.root.destroy()
