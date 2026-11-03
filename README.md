# WiFi Snooper – AP con captura de tráfico

Script Python que levanta un punto de acceso WiFi, comparte internet por la interfaz indicada y, por cada cliente conectado, captura archivos transferidos y coincidencias de patrones/credenciales en `Captures/<IP>_<MAC>/`.

## Requisitos

- Linux con `hostapd`, `dnsmasq`, `iptables`
- Interfaz WiFi que soporte modo AP (nl80211)
- **Ejecutar como root** (sudo)

## Instalación

```bash
pip install -r requirements.txt
```

## Uso

```bash
sudo python3 wifi-snooper.py -i eth0 -d wlan0 -n "MiRed" [opciones]
```

### Parámetros

| Parámetro | Descripción |
|-----------|-------------|
| `-i`, `--internet` | Interfaz con internet (ej: eth0) |
| `-d`, `--device` | Interfaz WLAN para el AP (ej: wlan0) |
| `-n`, `--name` | Nombre de la red (SSID) |
| `-p`, `--password` | Contraseña del AP (opcional) |
| `-e`, `--encryption` | Encriptación: wpa, wpa2, wpa3 (opcional) |
| `-s`, `--search` | Patrón de búsqueda en tráfico (repetible, regex) |
| `-v`, `--verbose` | Log detallado |
| `--ssl-intercept` | Redirige HTTPS (443) a mitmproxy para interceptar SSL (ver [SSL_INTERCEPT.md](SSL_INTERCEPT.md)) |

### Reglas del AP

- **Solo contraseña** → se usa WPA2.
- **Solo encriptación** → se genera una contraseña aleatoria y se muestra por log.
- **Sin contraseña ni encriptación** → AP abierto.

### Salida

- **Archivos**: descargas HTTP por cliente en `Captures/<IP>_<MAC>/` (nombre y tipo según cabeceras).
- **Patrones y credenciales**: coincidencias en `Captures/<IP>_<MAC>/leaks.log` (patrones de `-s` y patrones típicos de user/password/token/etc.).

### Detener

Pulsar **Ctrl+C** para cerrar el sniffer y el AP de forma ordenada.

## Ejemplo

```bash
sudo python3 wifi-snooper.py -i eth0 -d wlan0 -n "GuestNet" -p "secret123" -s "password" -s "cookie"
```

## Contact

Blog: https://xavilok.es
