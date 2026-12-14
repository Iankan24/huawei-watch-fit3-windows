# Huawei Watch Fit 3 — Windows Companion

Aplicación de escritorio nativa para Windows (y dashboard web opcional) para comunicarse directamente por **Bluetooth Low Energy (BLE)** con un **Huawei Watch Fit 3** (probado en `Solo-B09S` / `HarmonyOS 5.0.0.37`) sin SDK oficial ni Huawei Health.

> **Estado actual:** Emparejamiento HiChain3, reconexión silenciosa en Windows, lectura cifrada (AES-256-GCM) de métricas biométricas, activación de sensores, almacenamiento local en SQLite, cambio de esferas e **instalación directa de watchfaces `.hwt` personalizados en HarmonyOS `5.0.0.37`** están funcionando de extremo a extremo.

---

## Características actuales

### 1. Conexión BLE + Autenticación HiChain3
- Descubrimiento BLE e inspección GATT (`ble_scan.py`).
- Implementación en Python puro del framing **Huawei LPv2** (`0x5A`, fragmentación TX/RX, VarInt, TLV, CRC16-HQX) y criptografía **HiChain3** (`LinkParams` $\rightarrow$ `DeviceStatus` $\rightarrow$ `SecurityNegotiation` $\rightarrow$ `PinCode` $\rightarrow$ `HiChain` `op=1/2`) con sesión cifrada **AES-256-GCM**.
- Secuencia completa de inicialización post-emparejamiento para salir de la pantalla QR (`SupportedServices`, `SetTime`, `SetTimeZoneId`, `SendExtendedAccount`, `SetLanguageSetting`, `AcceptAgreement`, `ReverseCapabilities`, `SetUpDeviceStatus`, `ConnectStatus` y respuesta automática a `PhoneInfo` `0x01/0x10`).
- **Reconexión silenciosa en Windows:** resuelve el dispositivo emparejado directamente vía WinRT (`BluetoothLEDevice.from_bluetooth_address_async`) y refresca la caché GATT (`BluetoothCacheMode.UNCACHED`) para evitar tanto `BleakDeviceNotFoundError` como el error intermitente `Characteristic 0000fe02 not found`.

### 2. Biométricos y Sensores (`huawei_fit3/biometrics.py` + `db.py`)
- Consulta de información del dispositivo (`0x01/0x07`) y nivel de batería (`0x01/0x08` / `0x2A19`).
- Activación/desactivación de sensores del reloj:
  - **Frecuencia cardíaca continua** (`0x07/0x17`)
  - **Frecuencia cardíaca en tiempo real** (`0x07/0x1C`)
  - **SpO2 automático** (`0x07/0x24`)
  - **TruSleep** (`0x07/0x16`)
- Sincronización de totales diarios (`0x07/0x03`: pasos, calorías, distancia, último pulso), muestras por minuto (`0x07/0x0A` + `0x07/0x0B`: pasos, calorías, distancia, FC, SpO2, FC en reposo) y registros de sueño (`0x07/0x0C` + `0x07/0x0D`) persistidos en **SQLite** (`watch_fit3.db`).

### 3. Watchfaces y Explorador `.hwt` (`huawei_fit3/watchfaces.py`)
- Consulta de parámetros de pantalla del reloj (`0x27/0x01`): `408 × 480`, versiones `2.1,2.2,2.3`.
- Listado de esferas instaladas en el reloj con sus nombres reales (`0x27/0x02` + `0x27/0x06`), estado activo y flags (`Fábrica`, `Editable`, `Foto`).
- Activación y eliminación de esferas instaladas (`0x27/0x03`).
- Inspector y **codec binario `.hwt` (`huawei_fit3/hwt_codec.py`)**: lectura y escritura de sprites BGRA8888 comprimidos en RLE (`0x88882345` + `0x23456789`) y decodificación de la sección Protobuf de `com.huawei.watchface` (para adaptar/reescalar esferas `HWHD06` `280×456` a `HWHD13` `408×480` y traducir sprites de idioma o formato de fecha).
- Aviso de confirmación automático en la app si un `.hwt` declara una pantalla distinta a `HWHD13` (`408×480`), y throttling de broadcasts durante la subida para mantener fluida la UI.
- Cliente completo de transferencia de archivos (`0x28`: `FileInfoSend`, `FileHashSend`, `FileUploadConsultAck`, `FileNextChunkParams/Send`, `FileUploadResult`) y confirmación `0x27/0x05`.
- Incluye dos archivos `.hwt` de muestra en `watchfaces/` (`Stack_Mint_Fit.hwt` y `Stack_Mint_AOD_Fit.hwt`, `408 × 480` / `HWHD13`) provenientes de [lclpsoz/huawei-hwt-from-scratch](https://github.com/lclpsoz/huawei-hwt-from-scratch).

### 4. Interfaces incluidas
- **App de escritorio nativa Windows:** `desktop_app.py` (CustomTkinter + Pillow, con ícono propio en `assets/watch_fit3.ico` y `AppUserModelID` dedicado) y lanzador `Launch_Watch_Fit_3.bat`.
- **Dashboard web local (opcional):** `run_app.py` (FastAPI + WebSocket en `http://127.0.0.1:8765`).

---

## Estado de Watchfaces `.hwt`

En pruebas reales contra **HarmonyOS `5.0.0.37(C00M07)`**:
1. El reloj **no espera el archivo `.hwt` (ZIP) completo**, sino el payload interno **`com.huawei.watchface`** (o `watchface.bin` si viene re-empaquetado dentro) enviado con identificador `<9_digitos>_1.0.0` (replicando `HuaweiFwHelper` de Gadgetbridge).
2. Con esa extracción, la subida de `Stack_Mint_Fit.hwt` completó `0x28` + `WatchfaceConfirm (0x27/0x05, report_type=2)` y **quedó instalada y activada en el reloj** (`14` esferas totales, `Stack Mint` `350684598` `v1.0.0` activa).
3. Cambiar entre esferas instaladas y borrar esferas de usuario (`0x27/0x03`) también funciona directamente desde la app.

---

## Estructura del proyecto

```text
huawei-watch-fit3-win/
├── desktop_app.py            # App nativa de escritorio (CustomTkinter + Pillow)
├── assets/
│   ├── watch_fit3.ico        # Ícono nativo multi-resolución para Windows / barra de tareas
│   └── watch_fit3.png
├── Launch_Watch_Fit_3.bat    # Lanzador directo en Windows (pythonw)
├── run_app.py                # Servidor FastAPI + dashboard web local
├── ble_scan.py               # Escáner BLE e inspector GATT (genera gatt_dump.json)
├── lpv2_probe.py             # Probe diagnóstico LPv2 + HiChain3
├── pair_and_info.py          # Emparejamiento HiChain3 + secuencia de setup inicial
├── explore_watch.py          # CLI rápida para consultar watchfaces y muestras
├── requirements.txt
├── watchfaces/               # .hwt locales de prueba (408x480 / HWHD13)
├── huawei_fit3/
│   ├── protocol.py           # Framing LPv2, TLV, CRC16, AES-CBC / AES-GCM, HKDF
│   ├── auth.py               # Sesión HiChain3 + resolución WinRT + caché GATT uncached
│   ├── biometrics.py         # Lectura y activación de sensores biométricos
│   ├── watchfaces.py         # Gestión 0x27 e inspector/uploader 0x28 de .hwt
│   ├── hwt_codec.py          # Codec/extractor Protobuf + sprites RLE `com.huawei.watchface`
│   ├── db.py                 # Esquema y consultas SQLite
│   ├── manager.py            # Orquestador async (conexión, sync, upload, logs)
│   ├── app.py                # API REST + WebSocket FastAPI
│   └── static/index.html     # UI del dashboard web
└── BITACORA_PASO_A_PASO.md   # Registro detallado de hallazgos y resolución paso a paso
```

---

## Instalación y primer uso en Windows

### Requisitos
- Windows 10/11 con adaptador Bluetooth LE activo.
- Python 3.12+.

```powershell
pip install -r requirements.txt
```

### 1. Descubrir la MAC BLE del reloj
Si el reloj está conectado a Huawei Health en tu celular, no emitirá anuncios BLE abiertos. Desvinculalo o dejalo en pantalla de emparejamiento y ejecutá:

```powershell
python ble_scan.py
```

> **Nota importante:** La MAC que muestra el menú *Acerca de* del reloj suele diferir de la MAC BLE real (en nuestras pruebas, `01:C1:...:A4` en Classic vs `04:C1:...:A4` en BLE, `+3` en el primer octeto). Usá la dirección que aparece en `ble_scan.py`.

### 2. Emparejar por primera vez y completar el setup inicial
Además de correr el script, agregá el reloj en **Configuración de Windows > Bluetooth y dispositivos > Agregar dispositivo** para que Windows conserve el bonding BLE.

```powershell
python pair_and_info.py --address AA:BB:CC:DD:EE:FF --fresh --setup
```

Esto genera `device_creds.json` (ignorado por Git) con tu `android_id` y `auth_token` persistente, y envía la secuencia completa para que el reloj salga de la pantalla QR hacia la carátula normal.

### 3. Abrir la aplicación
* **App de escritorio nativa:**
  ```powershell
  python desktop_app.py
  ```
  *(o doble clic en `Launch_Watch_Fit_3.bat`)*

* **Dashboard web local (`http://127.0.0.1:8765`):**
  ```powershell
  python run_app.py
  ```

---

## Referencias y créditos
Este proyecto no habría sido posible sin el trabajo abierto de ingeniería inversa de la comunidad:
* [Freeyourgadget/Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) (soporte Huawei/Honor LPv2 y HiChain3).
* [zyv/huawei-lpv2](https://github.com/zyv/huawei-lpv2) (implementación Python de referencia de LPv2).
* [lclpsoz/huawei-hwt-from-scratch](https://github.com/lclpsoz/huawei-hwt-from-scratch) (especificación y `.hwt` de prueba para Watch Fit 3 `408×480` / `HWHD13`).
