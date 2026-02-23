# Interceptación SSL/TLS con control del AP

Al controlar el punto de acceso (AP), el tráfico de los clientes pasa por tu máquina. Eso permite hacer **MITM (man-in-the-middle)** sobre HTTPS de varias formas.

## Opciones

### 1. Proxy transparente (mitmproxy)

Un proxy HTTPS (por ejemplo **mitmproxy**) escucha en un puerto; el AP redirige el tráfico TCP 443 hacia ese proxy. El proxy:

- Acepta la conexión TLS del **cliente** (el navegador del usuario).
- Se conecta al **servidor** real y establece otra TLS.
- Puede **desencriptar** ambas conexiones y volver a encriptar, así que ves el tráfico en claro (y puedes guardar archivos, credenciales, etc.).

**Importante:** El cliente ve el **certificado del proxy**, no el del servidor final. Para que no haya aviso:

- El dispositivo del cliente debe **confiar en la CA del proxy** (instalar el certificado de mitmproxy como CA), o
- El usuario tiene que aceptar el aviso (“continuar de todos modos”) cada vez (o por sitio).

### 2. Webs con certificado autofirmado o caducado

Cuando el **servidor** (la web de destino) tiene certificado autofirmado o caducado:

- El proxy puede conectarse al servidor **sin verificar** el certificado (`verify=False`).
- Así el proxy obtiene el contenido en claro del servidor.
- El cliente sigue viendo el **certificado del proxy**. Si el usuario ya iba a aceptar un aviso en el servidor (autofirmado/caducado), en la práctica solo cambia que el aviso es ahora por el certificado del proxy. Si acepta, el proxy puede ver todo ese tráfico.

Es decir: **sí se puede interceptar** ese tráfico SSL (incluyendo webs con cert autofirmado o caducado), a costa de que el cliente vea y acepte el cert del proxy (o tenga instalada la CA del proxy).

### 3. SSL stripping (downgrade a HTTP)

Herramientas como **sslstrip** intentan hacer que el cliente use HTTP en lugar de HTTPS (por ejemplo modificando respuestas o redirecciones). Solo funciona donde el sitio no impone HTTPS (p. ej. HSTS). No desencriptas TLS; evitas que se use.

---

## Uso con este proyecto (mitmproxy)

### Requisitos

- `mitmproxy` instalado: `pip install mitmproxy` o `apt install mitmproxy`.

### Modo transparente

1. **Redirigir solo tráfico del AP (por ejemplo `wlan0`) al proxy:**

   ```bash
   iptables -t nat -A PREROUTING -i wlan0 -p tcp --dport 443 -j REDIRECT --to-port 8443
   ```

2. **Desactivar redirecciones ICMP** (recomendado en el router/AP):

   ```bash
   sysctl -w net.ipv4.conf.all.send_redirects=0
   ```

3. **Arrancar el proxy en modo transparente** (puerto 8443 por defecto en el script, para no chocar con el servidor de pruebas en 8080). Sin TTY usa **mitmdump**:

   ```bash
   mitmdump --mode transparent -p 8443
   ```

4. **En el cliente (móvil/PC):**  
   Para ver HTTPS sin avisos, instala la CA de mitmproxy (en el proxy se indica la URL para descargarla, p. ej. `http://mitm.it`).

### Opción en el script: `--ssl-intercept`

Si ejecutas el script con `--ssl-intercept`, él mismo:

- Comprueba si `mitmdump` está disponible (viene con el paquete mitmproxy).
- Pone `send_redirects=0`.
- Añade la regla NAT de REDIRECT (443 → 8443) solo para la interfaz del AP.
- Arranca `mitmdump --mode transparent` en segundo plano (mitmdump no requiere TTY).
- Al salir (Ctrl+C), elimina la regla y restaura `send_redirects`.

Los clientes que no tengan instalada la CA de mitmproxy verán un aviso de certificado (el del proxy); si aceptan, el tráfico queda interceptado. El script arranca mitmdump con **ssl_insecure=true**, de modo que el proxy **no verifica** el certificado del servidor de destino: así no aparecerá 502 Bad Gateway en sitios con certificado autofirmado o caducado.

---

## Limitaciones

- **Certificate pinning:** Apps que comprueban el certificado del servidor (p. ej. apps de banca) pueden fallar o no mostrar aviso; no se puede desencriptar sin romper el pinning.
- **HSTS:** El navegador puede forzar HTTPS y no usar HTTP; el proxy sigue siendo útil porque intercepta ese HTTPS.
- **Ética y legalidad:** Usar esto solo en redes y dispositivos que controles o tengas autorización explícita.
