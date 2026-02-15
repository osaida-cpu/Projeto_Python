import os
import base64
import sqlite3
import secrets
import string
import hashlib
from datetime import datetime

import tkinter as tk
from tkinter import ttk, messagebox

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    Fernet = None


DB_PATH = "senhas.db"
PBKDF2_ITERS = 250_000  # bom custo/benefício hoje
PASSWORD_LEN = 10
SYMBOLS = "!@#$%&*()-_=+[]{};:,.?/\\|"


# -------------------- Cripto / Derivação de chave --------------------

def pbkdf2_sha256(password: str, salt: bytes, iters: int = PBKDF2_ITERS, dklen: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=dklen)

def derive_fernet_key(master_password: str, salt: bytes) -> bytes:
    # Fernet precisa de 32 bytes em base64 urlsafe
    key_raw = pbkdf2_sha256(master_password, salt, dklen=32)
    return base64.urlsafe_b64encode(key_raw)

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# -------------------- Banco (SQLite) --------------------

def db_connect():
    return sqlite3.connect(DB_PATH)

def db_init():
    with db_connect() as con:
        cur = con.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt BLOB NOT NULL,
                master_hash BLOB NOT NULL
            );
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS vault (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                login TEXT NOT NULL,
                password_enc BLOB NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        con.commit()

def db_has_master() -> bool:
    with db_connect() as con:
        cur = con.cursor()
        cur.execute("SELECT COUNT(*) FROM meta WHERE id = 1;")
        return cur.fetchone()[0] == 1

def db_set_master(master_password: str):
    salt = secrets.token_bytes(16)
    master_hash = pbkdf2_sha256(master_password, salt, dklen=32)  # hash para validação

    with db_connect() as con:
        cur = con.cursor()
        cur.execute("DELETE FROM meta;")
        cur.execute("INSERT INTO meta (id, salt, master_hash) VALUES (1, ?, ?);", (salt, master_hash))
        con.commit()

def db_get_meta():
    with db_connect() as con:
        cur = con.cursor()
        cur.execute("SELECT salt, master_hash FROM meta WHERE id = 1;")
        row = cur.fetchone()
        return row  # (salt, master_hash) ou None

def db_insert(site: str, login: str, password_enc: bytes):
    with db_connect() as con:
        cur = con.cursor()
        cur.execute(
            "INSERT INTO vault (site, login, password_enc, created_at) VALUES (?, ?, ?, ?);",
            (site, login, password_enc, now_str())
        )
        con.commit()

def db_list_rows():
    with db_connect() as con:
        cur = con.cursor()
        cur.execute("SELECT id, site, login, created_at FROM vault ORDER BY id DESC;")
        return cur.fetchall()

def db_get_encrypted_password(row_id: int) -> bytes:
    with db_connect() as con:
        cur = con.cursor()
        cur.execute("SELECT password_enc FROM vault WHERE id = ?;", (row_id,))
        row = cur.fetchone()
        return row[0] if row else None

def db_delete(row_id: int):
    with db_connect() as con:
        cur = con.cursor()
        cur.execute("DELETE FROM vault WHERE id = ?;", (row_id,))
        con.commit()


# -------------------- Geração de senha --------------------

def gerar_senha(comprimento=PASSWORD_LEN) -> str:
    alphabet = string.ascii_letters + string.digits + SYMBOLS

    obrigatorios = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(SYMBOLS),
    ]
    restante = [secrets.choice(alphabet) for _ in range(comprimento - len(obrigatorios))]
    senha_lista = obrigatorios + restante
    secrets.SystemRandom().shuffle(senha_lista)
    return "".join(senha_lista)


# -------------------- UI: diálogo de senha mestra --------------------

class MasterDialog(tk.Toplevel):
    def __init__(self, parent, mode: str):
        super().__init__(parent)
        self.title("Senha mestra")
        self.resizable(False, False)
        self.mode = mode  # "create" ou "unlock"
        self.result = None

        ttk.Label(self, text=("Crie uma senha mestra" if mode == "create" else "Digite a senha mestra"),
                  font=("Segoe UI", 11)).grid(row=0, column=0, columnspan=2, padx=12, pady=(12, 8), sticky="w")

        ttk.Label(self, text="Senha:", font=("Segoe UI", 10)).grid(row=1, column=0, padx=12, pady=6, sticky="w")
        self.e1 = ttk.Entry(self, show="•", width=30)
        self.e1.grid(row=1, column=1, padx=12, pady=6)

        if mode == "create":
            ttk.Label(self, text="Confirmar:", font=("Segoe UI", 10)).grid(row=2, column=0, padx=12, pady=6, sticky="w")
            self.e2 = ttk.Entry(self, show="•", width=30)
            self.e2.grid(row=2, column=1, padx=12, pady=6)
            row_btn = 3
        else:
            self.e2 = None
            row_btn = 2

        btns = ttk.Frame(self)
        btns.grid(row=row_btn, column=0, columnspan=2, padx=12, pady=(10, 12), sticky="e")

        ttk.Button(btns, text="OK", command=self.on_ok).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Cancelar", command=self.on_cancel).pack(side="left")

        self.bind("<Return>", lambda e: self.on_ok())
        self.protocol("WM_DELETE_WINDOW", self.on_cancel)

        self.grab_set()
        self.e1.focus_set()
        self.update_idletasks()
        self._center(parent)

    def _center(self, parent):
        self.geometry(f"+{parent.winfo_rootx() + 60}+{parent.winfo_rooty() + 60}")

    def on_ok(self):
        p1 = self.e1.get().strip()
        if not p1:
            messagebox.showwarning("Aviso", "Digite a senha mestra.")
            return

        if self.mode == "create":
            p2 = self.e2.get().strip()
            if p1 != p2:
                messagebox.showerror("Erro", "As senhas não conferem.")
                return
            if len(p1) < 8:
                messagebox.showwarning("Aviso", "Recomendado: senha mestra com 8+ caracteres.")
                # deixa passar, mas avisa

        self.result = p1
        self.destroy()

    def on_cancel(self):
        self.result = None
        self.destroy()


# -------------------- App principal --------------------

class App(tk.Tk):
    def __init__(self):
        super().__init__()

        if Fernet is None:
            messagebox.showerror(
                "Dependência faltando",
                "Instale a biblioteca de criptografia:\n\npip install cryptography"
            )
            raise SystemExit(1)

        self.title("Mini Gerenciador de Senhas (SQLite + Cripto)")
        self.geometry("760x520")
        self.minsize(680, 460)

        db_init()

        self.fernet = None  # setado após unlock
        self._unlock_or_create_master()

        self.site_var = tk.StringVar()
        self.login_var = tk.StringVar()
        self.senha_var = tk.StringVar()

        self._ui()
        self.refresh_list()

    def _unlock_or_create_master(self):
        if not db_has_master():
            dlg = MasterDialog(self, mode="create")
            self.wait_window(dlg)
            if not dlg.result:
                raise SystemExit(0)
            db_set_master(dlg.result)

        # Unlock
        salt, master_hash = db_get_meta()
        for _ in range(3):
            dlg = MasterDialog(self, mode="unlock")
            self.wait_window(dlg)
            if not dlg.result:
                raise SystemExit(0)

            attempt_hash = pbkdf2_sha256(dlg.result, salt, dklen=32)
            if secrets.compare_digest(attempt_hash, master_hash):
                key = derive_fernet_key(dlg.result, salt)
                self.fernet = Fernet(key)
                return

            messagebox.showerror("Erro", "Senha mestra incorreta.")

        raise SystemExit(0)

    def _ui(self):
        outer = ttk.Frame(self, padding=12)
        outer.pack(fill="both", expand=True)

        form = ttk.LabelFrame(outer, text="Novo registro", padding=12)
        form.pack(fill="x")

        ttk.Label(form, text="Site:").grid(row=0, column=0, sticky="w", pady=6)
        ttk.Entry(form, textvariable=self.site_var).grid(row=0, column=1, sticky="ew", pady=6, padx=(8, 0))

        ttk.Label(form, text="Login:").grid(row=1, column=0, sticky="w", pady=6)
        ttk.Entry(form, textvariable=self.login_var).grid(row=1, column=1, sticky="ew", pady=6, padx=(8, 0))

        ttk.Label(form, text="Senha:").grid(row=2, column=0, sticky="w", pady=6)
        senha_entry = ttk.Entry(form, textvariable=self.senha_var, font=("Consolas", 11))
        senha_entry.grid(row=2, column=1, sticky="ew", pady=6, padx=(8, 0))

        btns = ttk.Frame(form)
        btns.grid(row=3, column=1, sticky="w", pady=(8, 0), padx=(8, 0))

        ttk.Button(btns, text="Gerar (10)", command=self.on_gerar).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Salvar", command=self.on_salvar).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Copiar senha", command=self.on_copiar).pack(side="left")

        form.columnconfigure(1, weight=1)

        # Lista
        box = ttk.LabelFrame(outer, text="Cofre (senhas criptografadas no banco)", padding=12)
        box.pack(fill="both", expand=True, pady=(12, 0))

        self.tree = ttk.Treeview(box, columns=("site", "login", "created"), show="headings", height=10)
        self.tree.heading("site", text="Site")
        self.tree.heading("login", text="Login")
        self.tree.heading("created", text="Criado em")
        self.tree.column("site", width=240, anchor="w")
        self.tree.column("login", width=220, anchor="w")
        self.tree.column("created", width=140, anchor="w")
        self.tree.pack(fill="both", expand=True)

        actions = ttk.Frame(box)
        actions.pack(fill="x", pady=(10, 0))

        ttk.Button(actions, text="Revelar senha selecionada", command=self.on_revelar).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Copiar senha selecionada", command=self.on_copiar_selecionada).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Excluir selecionada", command=self.on_excluir).pack(side="left")
        ttk.Button(actions, text="Atualizar lista", command=self.refresh_list).pack(side="right")

        self.status = ttk.Label(outer, text="", padding=(2, 10, 2, 0))
        self.status.pack(anchor="w")

        self.bind("<Return>", lambda e: self.on_salvar())

    def refresh_list(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        for row_id, site, login, created_at in db_list_rows():
            # guardo o row_id no iid
            self.tree.insert("", "end", iid=str(row_id), values=(site, login, created_at))
        self.status.config(text=f"Arquivo do banco: {os.path.abspath(DB_PATH)}")

    def on_gerar(self):
        self.senha_var.set(gerar_senha(PASSWORD_LEN))

    def on_salvar(self):
        site = self.site_var.get().strip()
        login = self.login_var.get().strip()
        senha = self.senha_var.get().strip()

        if not site or not login:
            messagebox.showwarning("Campos obrigatórios", "Preencha Site e Login.")
            return
        if not senha:
            messagebox.showwarning("Sem senha", "Gere ou digite uma senha antes de salvar.")
            return

        try:
            enc = self.fernet.encrypt(senha.encode("utf-8"))
            db_insert(site, login, enc)
            self.refresh_list()
            self.site_var.set("")
            self.login_var.set("")
            self.senha_var.set("")
            self.status.config(text="Registro salvo (senha criptografada no SQLite).")
        except Exception as e:
            messagebox.showerror("Erro", f"Falha ao salvar: {e}")

    def _get_selected_id(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return int(sel[0])

    def on_revelar(self):
        row_id = self._get_selected_id()
        if not row_id:
            messagebox.showwarning("Seleção", "Selecione um registro na lista.")
            return

        enc = db_get_encrypted_password(row_id)
        if not enc:
            messagebox.showerror("Erro", "Registro não encontrado.")
            return

        try:
            plain = self.fernet.decrypt(enc).decode("utf-8")
            messagebox.showinfo("Senha (revelada)", plain)
        except InvalidToken:
            messagebox.showerror("Erro", "Não foi possível decriptografar (senha mestra incorreta?).")

    def on_copiar(self):
        senha = self.senha_var.get().strip()
        if not senha:
            messagebox.showwarning("Sem senha", "Gere ou digite uma senha primeiro.")
            return
        self.clipboard_clear()
        self.clipboard_append(senha)
        self.status.config(text="Senha copiada.")

    def on_copiar_selecionada(self):
        row_id = self._get_selected_id()
        if not row_id:
            messagebox.showwarning("Seleção", "Selecione um registro na lista.")
            return

        enc = db_get_encrypted_password(row_id)
        if not enc:
            messagebox.showerror("Erro", "Registro não encontrado.")
            return

        try:
            plain = self.fernet.decrypt(enc).decode("utf-8")
            self.clipboard_clear()
            self.clipboard_append(plain)
            self.status.config(text="Senha selecionada copiada.")
        except InvalidToken:
            messagebox.showerror("Erro", "Não foi possível decriptografar.")

    def on_excluir(self):
        row_id = self._get_selected_id()
        if not row_id:
            messagebox.showwarning("Seleção", "Selecione um registro na lista.")
            return

        if messagebox.askyesno("Confirmar", "Excluir o registro selecionado?"):
            db_delete(row_id)
            self.refresh_list()
            self.status.config(text="Registro excluído.")


if __name__ == "__main__":
    app = App()
    app.mainloop()

