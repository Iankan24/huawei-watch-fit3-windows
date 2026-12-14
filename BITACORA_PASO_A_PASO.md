# Bitácora técnica paso a paso — Huawei Watch Fit 3 en Windows

Registro cronológico de todo lo investigado, los bloqueos reales que fueron apareciendo al trabajar contra un **Huawei Watch Fit 3** (`Solo-B09S`, `HarmonyOS 5.0.0.37`) desde Windows 11, y cómo se resolvió cada uno.

---

## Paso 1 — Verificación del entorno en Windows y primer escaneo BLE

1. Se verificó el hardware Bluetooth de la PC con `Get-PnpDevice -Class Bluetooth`:
   - Adaptador USB `Generic Bluetooth Radio` (`USB\VID_0A12&PID_0001`) y `Enumerador de Bluetooth LE de Microsoft` (`BTH\MS_BTHLE`) en estado `OK`.
   - Python `3.12.10` con `bleak 3.1.0` y `cryptography 48.0.0` disponibles.
2. Se creó `ble_scan.py` para descubrir dispositivos BLE e inspeccionar servicios GATT.
3. **Primer bloqueo:** mientras el reloj seguía enlazado a Huawei Health en el teléfono, no aparecía en ningún escaneo BLE (ni pasivo ni activo), e incluso intentando conectar por BLE directo a la MAC mostrada en *Ajustes > Acerca de* (`01:...:A4`), Windows devolvía `BleakDeviceNotFoundError` / `None`.
4. **Resolución:** En HarmonyOS, el reloj apaga el advertising BLE abierto cuando ya tiene un host vinculado. Tras desvincular el reloj y dejarlo en la pantalla de bienvenida/QR, `ble_scan.py` lo detectó de inmediato (`RSSI -51 dBm`), revelando además que **la MAC BLE real sumaba `+3` al primer octeto** respecto a la MAC informada en *Acerca de* (`01:...` $\rightarrow$ `04:...`).

---

## Paso 2 — Volcado GATT del Watch Fit 3

Al conectar con `ble_scan.py --address <MAC_BLE>`, el reloj negoció **MTU `517`** y expuso los siguientes servicios clave:
- `0000180f` (*Battery Service*): `00002a19` (`read`, `notify`) accesible directo.
- `0000180d` (*Heart Rate*): `00002a37` (`notify`) y `00002a38` (`read`).
- `0000fe86` (*HUAWEI Technologies Co., Ltd.*):
  - Canal principal LPv2: `0000fe01` (`write-without-response`) y `0000fe02` (`notify`).
  - Canal secundario: `0000fe05` (`write-without-response`) y `0000fe06` (`notify`).

---

## Paso 3 — Primer intento LPv2 clásico y descubrimiento de HiChain3

1. Usando el formato LPv2 (`0x5A` + longitud 2B + slice + payload + CRC16-HQX) basado en `zyv/huawei-lpv2`, se envió `LinkParams (0x01, 0x01)`.
2. El reloj respondió al instante con CRC válido:
   - `TLV 1 = 0x02` (`ProtocolVersion = V2`)
   - `TLV 2 = 1022` (`sliceSize`)
   - `TLV 3 = 514` (`mtu`)
   - `TLV 5 = 0x0001 + 16B nonce` (`authVersion = 1`)
   - **`TLV 7 = 0x04`** (`deviceSupportType = 4`)
3. **Segundo bloqueo:** al enviar el comando clásico `Auth (0x01, 0x13)`, el reloj no devolvió respuesta (timeout).
4. **Causa y resolución:** contrastando contra el código abierto de **Gadgetbridge** (`HuaweiSupportProvider.java` y `DeviceConfig.java`), `deviceSupportType == 4` indica que el reloj exige **HiChain3**, no el flujo `Auth (0x01, 0x13)` tradicional.

---

## Paso 4 — Implementación de HiChain3 y sesión cifrada AES-256-GCM

Se implementó la máquina de estados completa de HiChain3 en `huawei_fit3/auth.py` (`lpv2_probe.py` primero, luego `pair_and_info.py`):
1. `LinkParams (0x01, 0x01)` $\rightarrow$ negocia `sliceSize`, `mtu`, `authVersion=1`, `deviceSupportType=4`.
2. `DeviceStatus (0x01, 0x16)` $\rightarrow$ devolvió `status = 1`.
3. `SecurityNegotiation (0x01, 0x33)` con `authMode = 4` $\rightarrow$ el reloj respondió `TLV 1 = 0x04`, `TLV 2 = 0x01` (`authType = 5`, que activa `isHiChain3`), confirmando el uso de HiChain3.
4. `PinCode (0x01, 0x2C)` $\rightarrow$ devolvió el PIN cifrado en `TLV 1` + IV en `TLV 2`, descifrado con `AES-CBC-PKCS7` usando `DIGEST_SECRET_v1`.
5. `HiChain (0x01, 0x28)` en dos fases:
   - `operationCode = 1` (4 pasos JSON sobre ISO-PSK): valida tokens HMAC-SHA256, deriva clave de sesión `HKDF-SHA256 ("hichain_iso_session_key")` y descifra el `auth_token` persistente con `AES-GCM-NoPad` (guardado en `device_creds.json`).
   - `operationCode = 2` (bind): usa `auth_token` en los pasos 1, 2 y `messageId = 0x13` para derivar la clave final de sesión de 32 bytes vía `HKDF-SHA256 ("hichain_return_key")`.
6. **Bug real encontrado durante las pruebas:** el reloj devolvía un byte nulo `\x00` al final de la cadena JSON en `TLV 0x01`, provocando `json.decoder.JSONDecodeError: Extra data`. Se corrigió con `.rstrip("\x00").strip()` antes de `json.loads()`.
7. **Cifrado de transacciones:** para `deviceSupportType == 4`, Gadgetbridge cifra las tramas (`TLV 0x7C=1`, `0x7D=16B IV`, `0x7E=ciphertext`) usando **AES-256-GCM-NoPad** (no AES-CBC). Con esto se lograron descifrar de inmediato `ProductInfo (0x01, 0x07)`, `BatteryLevel (0x01, 0x08)` y `TodayTotals (0x07, 0x03)`.

---

## Paso 5 — Cómo sacar al reloj de la pantalla QR ("Emparejar")

1. **Tercer bloqueo:** aunque `HiChain` y las primeras lecturas cifradas funcionaban, la pantalla del reloj seguía mostrando el cartel del código QR esperando completar el alta con la app compañera.
2. Analizando `initializeDeviceConfigure()` e `initializeDynamicServices()` en Gadgetbridge (`HuaweiSupportProvider.java`) y capturando los paquetes `[Unsolicited]` enviados por el reloj, se identificó qué faltaba:
   - Enviar `SupportedServices (0x01, 0x02)`, `ExpandCapability (0x01, 0x37)`, `SettingRelated (0x01, 0x31)`.
   - Configurar hora y zona: `SetTime (0x01, 0x05)` y `SetTimeZoneId (0x01, 0x32)`.
   - Enviar cuenta extendida (`0x1A, 0x05`), país (`0x1A, 0x0A`), idioma (`0x0C, 0x01`), acuerdos (`AcceptAgreement 0x01, 0x30`), `ReverseCapabilities (0x01, 0x3F)`, `SetUpDeviceStatus (0x01, 0x3E)`, `ConnectStatus (0x01, 0x35)`, perfil de usuario (`0x07, 0x02`) y formato de fecha (`0x01, 0x04`).
   - **Responder al pedido `[Unsolicited] (0x01, 0x10)` (`PhoneInfo`)** que enviaba el propio reloj.
3. Al ejecutar esa secuencia completa (`pair_and_info.py --setup`), el reloj procesó el enlace, pidió borrar los datos anteriores y se reinició. Tras un último emparejamiento fresco (`--fresh --setup`) sobre ese estado limpio ya respondiendo `PhoneInfo`, **el reloj salió del QR e inició directamente en su carátula normal** con la hora sincronizada.

---

## Paso 6 — Reconexión silenciosa en Windows sin anuncios BLE

1. **Cuarto bloqueo:** al emparejar el reloj en Windows (`Configuración > Bluetooth y dispositivos`) y desconectar, `BleakClient("MAC")` fallaba con `BleakDeviceNotFoundError` porque en Windows Bleak ejecuta primero `BleakScanner.find_device_by_address()` esperando un advertisement, y el reloj emparejado ya no anuncia BLE abierto.
2. **Resolución:** inspeccionando `bleak/backends/winrt/client.py`, si se le pasa un objeto `BLEDevice` en vez de un `str`, Bleak saltea el escaneo y llama directo a `BluetoothLEDevice.from_bluetooth_address_async`. Se implementó `resolve_ble_target()` en `huawei_fit3/auth.py` usando WinRT directamente. Desde ese momento la reconexión silenciosa con `HiChain op=2` y `device_creds.json` funciona sin volver a pedir `PinCode`.
3. Además, en `auth.py` se añadió un reintento de `0.5s` en `LinkParams` para absorber la latencia del stack BLE de Windows al reconectar rápido.

---

## Paso 7 — Biométricos, búsqueda de `.hwt` y prueba real de subida

1. **Biométricos (`huawei_fit3/biometrics.py`):**
   - Se implementaron toggles para `TruSleep (0x07/0x16)`, `FC continua (0x07/0x17)`, `FC tiempo real (0x07/0x1C)` y `SpO2 automático (0x07/0x24)` — todos aceptados por el reloj con `100000` (`RESULT_SUCCESS`).
   - Se implementó el parseo de `TodayTotals (0x07/0x03)` y muestras por minuto (`0x07/0x0A` + `0x07/0x0B`) con SQLite (`watch_fit3.db`).
2. **Watchfaces (`.hwt`) (`huawei_fit3/watchfaces.py`):**
   - `WatchfaceParams (0x27/0x01)` reveló resolución **`408 × 480`** y versiones **`2.1,2.2,2.3`**.
   - `DeviceWatchInfo (0x27/0x02)` + `WatchfaceNameInfo (0x27/0x06)` listaron las **13 esferas instaladas** con sus nombres reales y flags.
   - Se consiguieron archivos `.hwt` específicos de Watch Fit 3 (`408 × 480` / `HWHD13`) desde `lclpsoz/huawei-hwt-from-scratch` (`Stack_Mint_Fit.hwt` y `Stack_Mint_AOD_Fit.hwt`).
   - Se implementó la máquina de estados completa de subida (`0x28/0x02..0x08` + `0x27/0x05`). En el primer intento (enviando el `.hwt` ZIP entero y versión `2.7.1`) el reloj no lo persistía y posteriormente devolvía error `100004` en `FileInfoSend (0x28/0x02)`.
   - Revisando `HuaweiFwHelper.java` y `HuaweiWatchfaceManager.java` en Gadgetbridge se encontró la causa exacta: el reloj espera **el binario interno `com.huawei.watchface`** (o `watchface.bin` si viene en sub-ZIP) extraído del `.hwt` y con nombre `<9_digitos>_1.0.0`.
   - Tras aplicar `extract_watchface_payload()` + `_1.0.0` en `huawei_fit3/watchfaces.py`, la subida de `Stack_Mint_Fit.hwt` **instaló y activó `Stack Mint` (`350684598`, `v1.0.0`) directamente en el Watch Fit 3** (pasando de 13 a 14 esferas en `0x27/0x02`).

---

## Paso 8 — Dashboard Web y App de Escritorio Nativa

1. Se construyó el backend en FastAPI + WebSocket (`huawei_fit3/app.py`, `manager.py`, `static/index.html`, `run_app.py`) verificado con `TestClient` (`GET /` 200, `GET /api/state` 200).
2. Finalmente se creó la **aplicación de escritorio nativa para Windows** en `desktop_app.py` usando **CustomTkinter + Pillow** (reutilizando `WatchManager` en un hilo `asyncio` dedicado) junto al lanzador `Launch_Watch_Fit_3.bat`, comprobando su arranque real en Windows (`Huawei Watch Fit 3 — Windows Companion`).

---

## Paso 9 — Solución al freeze de la UI durante la subida `.hwt` y compatibilidad `HWHD06` vs `HWHD13`

1. Al probar la subida de una esfera de terceros (`FitTurkeyTC0301_fit_2.2.1.hwt`, payload de `430.520` bytes), la aplicación de escritorio se congeló.
2. **Causa:** `manager.py` emitía un broadcast de estado en cada chunk subido (~234 notificaciones en segundos) y `_refresh_from_state()` en `desktop_app.py` destruía y regeneraba todos los `CTkImage` y widgets de listas en cada broadcast, saturando el hilo principal de Tkinter.
3. **Solución:**
   - En `huawei_fit3/manager.py` se limitaron los broadcasts de progreso (`>= 0.3s` o cambio de estado/finalización).
   - En `desktop_app.py` se agregaron cachés por firma (`_last_local_sig`, `_last_dev_sig`, `_last_samples_sig`, `_last_logs_sig`) para reconstruir solo las secciones que cambian, más un diálogo de confirmación previo si `<screen>` del `.hwt` no es `HWHD13` (`408 × 480`).

---

## Paso 10 — Fix de caché GATT en WinRT (`Characteristic 0000fe02 not found`)

1. Al reconectar rápidamente desde distintos procesos en Windows, `BleakClient` devolvía intermitentemente solo 3 servicios estándar (`0x1800`, `0x1801`, `0x180f`) omitiendo `0000fe86` / `0000fe02`, provocando `BleakCharacteristicNotFoundError`.
2. **Solución en `huawei_fit3/auth.py`:** dentro de `resolve_ble_target()`, antes de devolver el `BLEDevice`, se consulta explícitamente `await le.get_gatt_services_async(BluetoothCacheMode.UNCACHED)` y se cierra la referencia WinRT, obligando a Windows a refrescar la tabla GATT completa de 8 servicios.

---

## Paso 11 — Ingeniería inversa de `com.huawei.watchface` y adaptación nativa `HWHD13` en español

1. Aunque `FitTurkeyTC0301_fit_2.2.1.hwt` (`<screen>HWHD06</screen>`, diseñado para `280 × 456`) se instaló por `0x28/0x27`, en la pantalla del Watch Fit 3 (`408 × 480`) se mostraba comprimido/estrecho y en inglés (`SUN..SAT`, formato de fecha `Sep 5`).
2. **Hallazgo del formato binario (`huawei_fit3/hwt_codec.py`):**
   - **Cabecera (16 bytes `<HHIII`):** `(version=2, pb_size, img_table_size, img_blob_size, tail=0)`.
   - **Sección 1 (`pb_size`):** árbol **Protobuf** con grupos:
     - `Grupo 0` (`1:0`): fondo e íconos estáticos (`4` = sprite fondo, `5` = ítems `(x, y)`).
     - `Grupo 1` (`1:1`): reloj digital grande (decenas/unidades hora `59/60`, minutos `61/62`, dos puntos `64`).
     - `Grupo 2` (`1:2`): fecha (array de meses `data_type=51` con 12 sprites `'050'..'061'`, día del mes `data_type=17` en caja de texto).
     - `Grupo 3` (`1:3`): barra semanal (`data_type=52` con índice `1=Lunes..7=Domingo`), batería (`54` + `%` `9`), clima (`53` + temp `4`), pasos (`0`), kcal (`1`), pulso (`2`) y distancia (`146`).
   - **Sección 2 (`img_table_size`):** pares `<II` `(offset, size)` para sprites `'001'..'NNN'` (`'001'` = miniatura embebida `240×282`).
   - **Sección 3 (`img_blob_size`):** cada sprite empieza con cabecera `<IHH` (`magic=0x88882345`, `width`, `height`) seguida de píxeles **BGRA8888** comprimidos con RLE mediante el marcador `0x23456789` (`b"\x89\x67\x45\x23" + color_4B + count_u32`).
3. **Optimización RLE clave:** reescalar sprites con filtros con *ringing* (Lanczos) rompe las corridas RLE en zonas sólidas y dispara el tamaño binario (>620 KB); usando interpolación bilineal + limpieza/posterización controlada de interiores sólidos y bordes alfa, el payload bajó a **`441.904` bytes**, transfiriéndose en ~28 segundos.
4. Con ese codec se reconstruyó la esfera nativa `408 × 480` (`HWHD13`) con días `LUN..DOM`, fecha española (`Día Mes`), etiquetas `ENTRENO / Pasos / Lpm / Kcal / KM`, instalándose y activándose con éxito en el reloj (`FitTurkey ES`, `ID 219190174`).

---

## Paso 12 — Ícono propio de Windows

- CustomTkinter mostraba por defecto su ícono genérico azul (compartido por cualquier app hecha con `CTk`).
- Se generó un ícono multi-resolución propio del reloj (`assets/watch_fit3.ico` y `.png`), se asignó un `AppUserModelID` dedicado (`iankan.huawei.watchfit3.companion`) y se reaplicó el ícono tras el callback interno de `CTk` a los `250ms` para distinguirlo tanto en la barra de título como en la barra de tareas de Windows.
