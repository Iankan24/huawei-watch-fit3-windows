"""
Aplicación de escritorio nativa para Windows — Huawei Watch Fit 3 Companion.
Usa CustomTkinter + Pillow + WatchManager (BLE LPv2 / HiChain3 + SQLite).
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import io
import threading
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Callable, Coroutine

import customtkinter as ctk
from PIL import Image, ImageTk

from huawei_fit3.manager import WatchManager

BASE_DIR = Path(__file__).resolve().parent
ICON_ICO_PATH = BASE_DIR / "assets" / "watch_fit3.ico"
ICON_PNG_PATH = BASE_DIR / "assets" / "watch_fit3.png"


def _set_windows_app_id() -> None:
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("iankan.huawei.watchfit3.companion")
    except Exception:
        pass


class AsyncBridge:
    """Ejecuta corrutinas de WatchManager en un loop asyncio dedicado en segundo plano."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def submit(
        self,
        coro: Coroutine[Any, Any, Any],
        on_done: Callable[[Any], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)

        def _cb(f) -> None:
            try:
                res = f.result()
                if on_done:
                    on_done(res)
            except Exception as exc:
                if on_error:
                    on_error(exc)

        fut.add_done_callback(_cb)


class WatchFit3DesktopApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Huawei Watch Fit 3 — Windows Companion")
        self.geometry("1180x760")
        self.minsize(980, 660)
        self._icon_photo: ImageTk.PhotoImage | None = None
        self._apply_icon()
        # CustomTkinter reaplica su ícono interno ~200ms después en Windows
        self.after(250, self._apply_icon)

        self.bridge = AsyncBridge()
        self.manager = WatchManager(BASE_DIR)
        self.manager.add_listener(self._on_manager_update)

        self._img_refs: list[ctk.CTkImage] = []
        self._last_local_sig: Any = None
        self._last_dev_sig: Any = None
        self._last_samples_sig: Any = None
        self._last_logs_sig: Any = None
        self._build_ui()
        self._refresh_from_state(self.manager.get_state())
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _apply_icon(self) -> None:
        try:
            if ICON_PNG_PATH.exists():
                self._icon_photo = ImageTk.PhotoImage(Image.open(ICON_PNG_PATH))
                self.iconphoto(True, self._icon_photo)
            if ICON_ICO_PATH.exists():
                self.iconbitmap(default=str(ICON_ICO_PATH))
                self.wm_iconbitmap(str(ICON_ICO_PATH))
        except Exception:
            pass

    def _on_manager_update(self, state: dict[str, Any]) -> None:
        self.after(0, lambda: self._refresh_from_state(state))

    def _run_bg(self, coro: Coroutine[Any, Any, Any], msg_prefix: str = "") -> None:
        def _err(exc: Exception) -> None:
            self.after(0, lambda: messagebox.showerror("Watch Fit 3", f"{msg_prefix}{exc}"))

        self.bridge.submit(coro, on_error=_err)

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Header
        header = ctk.CTkFrame(self, corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 8))
        header.grid_columnconfigure(0, weight=1)

        left = ctk.CTkFrame(header, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w", padx=16, pady=12)
        ctk.CTkLabel(left, text="Huawei Watch Fit 3", font=ctk.CTkFont(size=20, weight="bold")).pack(anchor="w")
        self.lbl_meta = ctk.CTkLabel(left, text="Sin sincronizar todavía", text_color="#94a3b8", font=ctk.CTkFont(size=12))
        self.lbl_meta.pack(anchor="w")

        right = ctk.CTkFrame(header, fg_color="transparent")
        right.grid(row=0, column=1, sticky="e", padx=16, pady=12)
        self.lbl_status = ctk.CTkLabel(
            right, text="● Desconectado", text_color="#94a3b8", font=ctk.CTkFont(size=13, weight="bold")
        )
        self.lbl_status.pack(side="left", padx=(0, 14))

        ctk.CTkButton(right, text="Conectar", width=95, command=lambda: self._run_bg(self.manager.connect(), "Error al conectar: ")).pack(side="left", padx=4)
        ctk.CTkButton(right, text="Desconectar", width=105, fg_color="#334155", hover_color="#475569", command=lambda: self._run_bg(self.manager.disconnect())).pack(side="left", padx=4)
        ctk.CTkButton(right, text="Sincronizar ahora", width=135, fg_color="#0ea5e9", hover_color="#0284c7", command=lambda: self._run_bg(self.manager.sync_all(), "Error en sync: ")).pack(side="left", padx=4)

        # Tabs
        self.tabs = ctk.CTkTabview(self, corner_radius=12)
        self.tabs.grid(row=1, column=0, sticky="nsew", padx=16, pady=(4, 16))
        self.tab_bio = self.tabs.add("Biométricos & Sensores")
        self.tab_wf = self.tabs.add("Watchfaces (.hwt)")

        self._build_bio_tab()
        self._build_wf_tab()

    def _build_bio_tab(self) -> None:
        self.tab_bio.grid_columnconfigure(0, weight=1)
        self.tab_bio.grid_rowconfigure(1, weight=1)

        # 6 metric cards
        cards_frame = ctk.CTkFrame(self.tab_bio, fg_color="transparent")
        cards_frame.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 12))
        for i in range(6):
            cards_frame.grid_columnconfigure(i, weight=1)

        self.metric_labels: dict[str, ctk.CTkLabel] = {}
        defs = [
            ("steps", "PASOS HOY", "0"),
            ("calories", "CALORÍAS", "0 kcal"),
            ("distance", "DISTANCIA", "0 m"),
            ("hr", "FRECUENCIA CARDÍACA", "-- lpm"),
            ("spo2", "SpO2", "-- %"),
            ("battery", "BATERÍA", "-- %"),
        ]
        for idx, (key, title, init_val) in enumerate(defs):
            card = ctk.CTkFrame(cards_frame, corner_radius=12)
            card.grid(row=0, column=idx, sticky="nsew", padx=5)
            ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=11, weight="bold"), text_color="#94a3b8").pack(anchor="w", padx=12, pady=(10, 2))
            val_lbl = ctk.CTkLabel(card, text=init_val, font=ctk.CTkFont(size=22, weight="bold"))
            val_lbl.pack(anchor="w", padx=12, pady=(0, 12))
            self.metric_labels[key] = val_lbl

        # Split lower area: left = samples table, right = sensors + BLE log
        lower = ctk.CTkFrame(self.tab_bio, fg_color="transparent")
        lower.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        lower.grid_columnconfigure(0, weight=3)
        lower.grid_columnconfigure(1, weight=2)
        lower.grid_rowconfigure(0, weight=1)

        # Left: samples log
        left_panel = ctk.CTkFrame(lower, corner_radius=12)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left_panel.grid_columnconfigure(0, weight=1)
        left_panel.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(left_panel, text="Muestras biométricas recientes (por minuto)", font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))
        self.samples_box = ctk.CTkTextbox(left_panel, font=ctk.CTkFont(family="Consolas", size=12))
        self.samples_box.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))

        # Right: sensors + BLE log
        right_panel = ctk.CTkFrame(lower, corner_radius=12)
        right_panel.grid(row=0, column=1, sticky="nsew")
        right_panel.grid_columnconfigure(0, weight=1)
        right_panel.grid_rowconfigure(4, weight=1)

        ctk.CTkLabel(right_panel, text="Sensores del reloj", font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))

        toggles = ctk.CTkFrame(right_panel, fg_color="transparent")
        toggles.grid(row=1, column=0, sticky="ew", padx=12)
        self.sw_chr = ctk.CTkSwitch(toggles, text="FC Continua")
        self.sw_rhr = ctk.CTkSwitch(toggles, text="FC Tiempo Real")
        self.sw_spo2 = ctk.CTkSwitch(toggles, text="SpO2 Automático")
        self.sw_sleep = ctk.CTkSwitch(toggles, text="TruSleep")
        for sw in (self.sw_chr, self.sw_rhr, self.sw_spo2, self.sw_sleep):
            sw.select()
            sw.pack(anchor="w", pady=4)

        ctk.CTkButton(
            right_panel,
            text="Aplicar sensores en el reloj",
            fg_color="#10b981",
            hover_color="#059669",
            text_color="#052e1f",
            command=self._apply_sensors,
        ).grid(row=2, column=0, sticky="ew", padx=12, pady=(8, 12))

        ctk.CTkLabel(right_panel, text="Registro BLE", font=ctk.CTkFont(size=13, weight="bold")).grid(row=3, column=0, sticky="w", padx=14, pady=(2, 4))
        self.logs_box = ctk.CTkTextbox(right_panel, font=ctk.CTkFont(family="Consolas", size=11))
        self.logs_box.grid(row=4, column=0, sticky="nsew", padx=12, pady=(0, 12))

    def _build_wf_tab(self) -> None:
        self.tab_wf.grid_columnconfigure(0, weight=1)
        self.tab_wf.grid_rowconfigure(1, weight=1)

        # Upload bar + local HWTs
        top = ctk.CTkFrame(self.tab_wf, corner_radius=12)
        top.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 10))
        top.grid_columnconfigure(0, weight=1)

        bar = ctk.CTkFrame(top, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", padx=12, pady=10)
        ctk.CTkLabel(bar, text="Archivos .hwt locales (408×480 / HWHD13)", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left")
        ctk.CTkButton(bar, text="Elegir archivo .hwt e instalar...", fg_color="#0ea5e9", hover_color="#0284c7", command=self._pick_and_upload_hwt).pack(side="right")

        self.lbl_upload = ctk.CTkLabel(top, text="Listo para probar archivos .hwt", text_color="#94a3b8", font=ctk.CTkFont(size=12))
        self.lbl_upload.grid(row=1, column=0, sticky="w", padx=12)
        self.progress_bar = ctk.CTkProgressBar(top)
        self.progress_bar.grid(row=2, column=0, sticky="ew", padx=12, pady=(4, 10))
        self.progress_bar.set(0)

        self.local_wf_scroll = ctk.CTkScrollableFrame(top, orientation="horizontal", height=270, fg_color="transparent")
        self.local_wf_scroll.grid(row=3, column=0, sticky="ew", padx=8, pady=(0, 8))

        # Device watchfaces list
        bottom = ctk.CTkFrame(self.tab_wf, corner_radius=12)
        bottom.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        bottom.grid_columnconfigure(0, weight=1)
        bottom.grid_rowconfigure(1, weight=1)

        self.lbl_dev_wf_title = ctk.CTkLabel(bottom, text="Esferas instaladas en tu Watch Fit 3", font=ctk.CTkFont(size=14, weight="bold"))
        self.lbl_dev_wf_title.grid(row=0, column=0, sticky="w", padx=14, pady=(10, 4))
        self.dev_wf_scroll = ctk.CTkScrollableFrame(bottom, fg_color="transparent")
        self.dev_wf_scroll.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

    def _apply_sensors(self) -> None:
        self._run_bg(
            self.manager.set_sensors(
                continuous_hr=bool(self.sw_chr.get()),
                realtime_hr=bool(self.sw_rhr.get()),
                auto_spo2=bool(self.sw_spo2.get()),
                trusleep=bool(self.sw_sleep.get()),
            ),
            "Error configurando sensores: ",
        )

    def _confirm_and_install_hwt(self, hwt_path: Path) -> None:
        try:
            from huawei_fit3.watchfaces import inspect_hwt

            meta = inspect_hwt(hwt_path)
            screen = (meta.get("screen") or "").upper()
            if screen and screen != "HWHD13":
                ok = messagebox.askyesno(
                    "Resolución distinta",
                    f"Este archivo declara pantalla '{screen}' (Watch Fit 3 usa 'HWHD13' / 408×480).\n\n"
                    "El reloj podría rechazarlo o mostrarlo recortado.\n¿Querés intentar instalarlo igual?",
                )
                if not ok:
                    return
        except Exception:
            pass
        self._run_bg(self.manager.install_hwt_file(hwt_path), "Error instalando .hwt: ")

    def _pick_and_upload_hwt(self) -> None:
        path = filedialog.askopenfilename(
            title="Seleccionar watchface .hwt",
            initialdir=str(self.manager.watchfaces_dir),
            filetypes=[("Huawei Watchface", "*.hwt"), ("Todos los archivos", "*.*")],
        )
        if path:
            self._confirm_and_install_hwt(Path(path))

    def _refresh_from_state(self, state: dict[str, Any]) -> None:
        conn = state.get("connection", {})
        status = conn.get("status", "disconnected")
        if status == "connected":
            self.lbl_status.configure(text="● Conectado", text_color="#34d399")
        elif status == "connecting":
            self.lbl_status.configure(text="● Conectando...", text_color="#fbbf24")
        else:
            self.lbl_status.configure(text="● Desconectado", text_color="#94a3b8")

        dev = state.get("device")
        if dev:
            sync_str = f" · Último sync: {conn['last_sync_at']}" if conn.get("last_sync_at") else ""
            self.lbl_meta.configure(text=f"{dev['model']} · FW {dev['firmware']} · MAC {dev['mac']}{sync_str}")

        today = state.get("today") or {}
        latest = state.get("latest_metrics") or {}
        hr_val = latest.get("heart_rate") or today.get("heart_rate_last")
        self.metric_labels["steps"].configure(text=str(today.get("steps", 0)))
        self.metric_labels["calories"].configure(text=f"{today.get('calories', 0)} kcal")
        self.metric_labels["distance"].configure(text=f"{today.get('distance_m', 0)} m")
        self.metric_labels["hr"].configure(text=f"{hr_val if hr_val is not None else '--'} lpm")
        self.metric_labels["spo2"].configure(text=f"{latest['spo2'] if latest.get('spo2') is not None else '--'} %")
        bat = dev.get("battery") if dev else None
        self.metric_labels["battery"].configure(text=f"{bat if bat is not None else '--'} %")

        # Muestras por minuto (solo redibujar si cambiaron métricas o último timestamp)
        samples = state.get("samples", [])
        last_s = samples[-1] if samples else {}
        samples_sig = (
            len(samples),
            last_s.get("ts"),
            last_s.get("heart_rate"),
            last_s.get("spo2"),
            latest.get("heart_rate"),
            latest.get("spo2"),
        )
        if samples_sig != self._last_samples_sig:
            self._last_samples_sig = samples_sig
            self.samples_box.delete("1.0", "end")
            if not samples:
                self.samples_box.insert("end", "Sin muestras sincronizadas todavía.\n")
            else:
                lines = ["Hora      | Pasos | Kcal | Dist(m) | FC(lpm) | SpO2(%) | Reposo"]
                lines.append("-" * 68)
                for s in reversed(samples[-60:]):
                    tstr = datetime.fromtimestamp(s["ts"]).strftime("%H:%M:%S")
                    lines.append(
                        f"{tstr}  | {str(s.get('steps') or '-'):>5} | {str(s.get('calories') or '-'):>4} | "
                        f"{str(s.get('distance_m') or '-'):>7} | {str(s.get('heart_rate') or '-'):>7} | "
                        f"{str(s.get('spo2') or '-'):>7} | {str(s.get('resting_hr') or '-')}"
                    )
                self.samples_box.insert("end", "\n".join(lines))

        # Logs (solo si cambiaron)
        logs = state.get("logs", [])
        logs_sig = (len(logs), logs[-1] if logs else None)
        if logs_sig != self._last_logs_sig:
            self._last_logs_sig = logs_sig
            self.logs_box.delete("1.0", "end")
            self.logs_box.insert("end", "\n".join(logs))
            self.logs_box.see("end")

        # Upload progress
        up = state.get("upload", {})
        self.progress_bar.set((up.get("progress") or 0) / 100.0)
        if up.get("error"):
            self.lbl_upload.configure(text=f"Error: {up['error']}", text_color="#f87171")
        else:
            self.lbl_upload.configure(text=up.get("message") or "Listo para probar archivos .hwt", text_color="#94a3b8")

        # Local HWTs (solo reconstruir tarjetas e imágenes si cambió la carpeta)
        local_hwts = state.get("local_hwt", [])
        local_sig = tuple((h.get("filename"), h.get("size_bytes")) for h in local_hwts)
        if local_sig != self._last_local_sig:
            self._last_local_sig = local_sig
            for child in self.local_wf_scroll.winfo_children():
                child.destroy()
            self._img_refs.clear()
            for h in local_hwts:
                card = ctk.CTkFrame(self.local_wf_scroll, width=210, corner_radius=10)
                card.pack(side="left", padx=6, pady=4, fill="y")
                if h.get("preview_b64"):
                    try:
                        raw = base64.b64decode(h["preview_b64"].split(",", 1)[1])
                        pil_img = Image.open(io.BytesIO(raw))
                        c_img = ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=(96, 113))
                        self._img_refs.append(c_img)
                        ctk.CTkLabel(card, image=c_img, text="").pack(pady=(8, 4))
                    except Exception:
                        pass
                ctk.CTkLabel(card, text=h.get("title") or h["filename"], font=ctk.CTkFont(size=13, weight="bold")).pack(padx=10)
                ctk.CTkLabel(card, text=f"{h.get('screen', '?')} · v{h.get('version', '?')}", text_color="#94a3b8", font=ctk.CTkFont(size=11)).pack(padx=10, pady=(0, 6))
                h_path = self.manager.watchfaces_dir / h["filename"]
                ctk.CTkButton(
                    card,
                    text="Instalar en reloj",
                    height=28,
                    fg_color="#10b981",
                    hover_color="#059669",
                    text_color="#052e1f",
                    command=lambda p=h_path: self._confirm_and_install_hwt(p),
                ).pack(padx=10, pady=(0, 8), fill="x")

        # Device watchfaces (solo reconstruir si cambió la lista del reloj)
        wfs = state.get("watchfaces", [])
        dev_sig = tuple((w["file_name"], w["version"], w.get("is_current")) for w in wfs)
        if dev_sig != self._last_dev_sig:
            self._last_dev_sig = dev_sig
            for child in self.dev_wf_scroll.winfo_children():
                child.destroy()
            self.lbl_dev_wf_title.configure(text=f"Esferas instaladas en tu Watch Fit 3 ({len(wfs)})")
            for w in wfs:
                row = ctk.CTkFrame(self.dev_wf_scroll, corner_radius=10)
                row.pack(fill="x", padx=6, pady=4)
                title = w.get("display_name") or w["file_name"]
                badges = []
                if w.get("is_current"):
                    badges.append("ACTIVA")
                if w.get("is_factory"):
                    badges.append("Fábrica")
                if w.get("is_editable"):
                    badges.append("Editable")
                if w.get("is_photo"):
                    badges.append("Foto")
                meta_txt = f"{title}   (ID {w['file_name']} · v{w['version']})"
                if badges:
                    meta_txt += f"   [{' · '.join(badges)}]"
                ctk.CTkLabel(
                    row,
                    text=meta_txt,
                    font=ctk.CTkFont(size=13, weight=("bold" if w.get("is_current") else "normal")),
                    text_color=("#34d399" if w.get("is_current") else "#e2e8f0"),
                ).pack(side="left", padx=12, pady=10)

                if not w.get("is_factory") and not w.get("is_current"):
                    ctk.CTkButton(
                        row,
                        text="Borrar",
                        width=70,
                        fg_color="#7f1d1d",
                        hover_color="#991b1b",
                        command=lambda fn=w["file_name"], ver=w["version"]: self._run_bg(self.manager.delete_watchface(fn, ver), "Error borrando: "),
                    ).pack(side="right", padx=(4, 10), pady=8)

                ctk.CTkButton(
                    row,
                    text=("Activa" if w.get("is_current") else "Activar"),
                    width=85,
                    state=("disabled" if w.get("is_current") else "normal"),
                    command=lambda fn=w["file_name"], ver=w["version"]: self._run_bg(self.manager.activate_watchface(fn, ver), "Error activando: "),
                ).pack(side="right", padx=4, pady=8)

    def _on_close(self) -> None:
        try:
            self.bridge.submit(self.manager.disconnect())
        except Exception:
            pass
        self.destroy()


if __name__ == "__main__":
    _set_windows_app_id()
    app = WatchFit3DesktopApp()
    app.mainloop()
