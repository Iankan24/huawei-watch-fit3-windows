"""
Punto de entrada principal de la aplicación Windows para Huawei Watch Fit 3.
Inicia el servidor FastAPI en http://127.0.0.1:8765 y abre el dashboard en el navegador.
"""

from __future__ import annotations

import threading
import time
import webbrowser

import uvicorn


def _open_browser() -> None:
    time.sleep(1.2)
    webbrowser.open("http://127.0.0.1:8765")


if __name__ == "__main__":
    threading.Thread(target=_open_browser, daemon=True).start()
    uvicorn.run("huawei_fit3.app:app", host="127.0.0.1", port=8765, reload=False)
