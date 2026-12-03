# Arquitectura SOC/SOAR Open Source (Wazuh + Shuffle + pfSense + Ansible)

Implementación integral de una prueba de concepto (PoC) de un **Centro de Operaciones de Seguridad con capacidades de Orquestación, Automatización y Respuesta ante Incidentes (SOC/SOAR)** basado exclusivamente en herramientas de código abierto.

El proyecto abarca desde la visibilidad perimetral y detección en *endpoints* hasta la normalización de eventos, enriquecimiento con inteligencia de amenazas (**VirusTotal API v3**), mapeo táctico (**MITRE ATT&CK / D3FEND**), notificación en tiempo real (**Telegram**), gestión formal de incidentes (**GLPI**) y aprovisionamiento automatizado de agentes (**Ansible**).

---

## 1. Arquitectura y Topología de Red

La infraestructura segmenta el tráfico en tres redes diferenciadas para aislar los sensores perimetrales, el enlace de tránsito y el núcleo virtualizado sobre **Proxmox VE**:

* **Segmento Externo / WAN (`192.168.94.0/24`):** Simula el entorno externo y aloja *endpoints* remotos que reportan telemetría atravesando el firewall perimetral mediante redirección de puertos (*Port Forwarding* `TCP/1514` y `TCP/1515`).
* **Enlace de Tránsito (`10.10.10.0/24`):** Subred punto a punto entre la interfaz LAN de **pfSense** (`10.10.10.1`) y la interfaz WAN del router interno (`10.10.10.99`).
* **Red Interna SOC (`192.168.0.0/24`):** Segmento protegido detrás del router interno (`192.168.0.1`) que aloja el hipervisor Proxmox VE, los servidores SIEM/SOAR, el nodo de control Ansible y la estación de administración.

![Topología de Red](docs/img/topologia_red.jpg)

### Inventario de Nodos y Direccionamiento

| Nodo / Host | Plataforma / SO | Rol en la Arquitectura | Dirección IP | Puertos y Protocolos Clave |
| :--- | :--- | :--- | :--- | :--- |
| **pfSense** | FreeBSD / pfSense | Firewall perimetral, Suricata IDS y Squid Proxy | `192.168.94.197` (WAN)<br>`10.10.10.1` (LAN) | Salida Syslog `514/udp` hacia Wazuh;<br>NAT `1514/tcp`, `1515/tcp` hacia `192.168.0.103` |
| **Router Interno** | TP-Link `tl-wr850n` | Enrutamiento inter-red hacia el núcleo SOC | `10.10.10.99` (WAN)<br>`192.168.0.1` (LAN) | Enrutamiento estático hacia `192.168.0.0/24` |
| **proxmox** | Debian / Proxmox VE | Hipervisor Type-1 de servicios SOC | `192.168.0.101` | Consola web `8006/tcp` |
| **wazuh-siem** | Ubuntu Server 24.04 | Wazuh Manager 4.14.9, Indexer y Filebeat | `192.168.0.103` | `1514/tcp` (Agentes), `1515/tcp` (Authd), `514/udp` (Syslog), `9200/tcp` (Indexer TLS) |
| **shuffle-soar** | Linux + Docker | Motor SOAR Shuffle (`Recepcion de alertas`) | `192.168.0.102` | `3001/tcp` (Interfaz web y Webhooks) |
| **ansible-ctrl** | Linux Control Node | Despliegue y configuración de agentes | `192.168.0.104` | Salida `22/tcp` (SSH) / WinRM hacia hosts |
| **PC-ADMIN** | Estación de trabajo | Operación, monitoreo y pruebas de intrusión | `192.168.0.100` | Acceso HTTPS/SSH a consolas de gestión |

---

## 2. Flujo de Detección, Orquestación y Respuesta

![Flujo Lógico SOC/SOAR](docs/img/flujo_soar.jpg)

### 2.1. Seguridad Perimetral y Telemetría (pfSense + Suricata + Squid)
* **Filtrado de paquetes (`filterlog`):** Registro de decisiones de bloqueo y paso IPv4/IPv6 (TCP, UDP, ICMP).
* **Suricata IDS:** Inspección profunda de paquetes sobre la interfaz LAN, exportando alertas `fast.log` y `EVE JSON` hacia Wazuh vía Syslog (`UDP/514`).
* **Squid Proxy:** Control de acceso HTTP/HTTPS y registro de denegaciones (`TCP_DENIED / 403`).

### 2.2. SIEM, Correlación y Respuesta Activa (Wazuh 4.14.9)
* **Decodificadores personalizados (PCRE2):** Parsing específico para `filterlog`, `suricata-fastlog`, `suricata-eve`, `squid-syslog` y salidas de escaneo `wazuh-yara`.
* **Detección de malware con FIM + YARA:** Ante la creación de archivos sospechosos en `/opt/yara-lab/` (regla `100701`), Wazuh dispara automáticamente el *Active Response* `yara.sh` y escala a alerta crítica (`100700`, nivel 12) ante coincidencia positiva.
* **Conector SOAR:** El integrador `custom-shuffle-normalizer` remite en tiempo real toda alerta con severidad `level >= 10` hacia el webhook de Shuffle.

#### Matriz de Reglas Personalizadas

| ID Regla | Fuente | Condición de Disparo | MITRE ATT&CK | Nivel |
| :--- | :--- | :--- | :--- | :---: |
| `100600` | SSH (`sshd`) | Intento de acceso con usuario inexistente (`if_sid 5710`) | `T1110.001`, `T1021.004` | **10** |
| `100601` | SSH (`sshd`) | Fuerza bruta: 8+ fallos en 120 s seguidos de cierre de conexión | `T1110.001`, `T1021.004` | **10** |
| `100602` | SSH (`sshd`) | Login SSH exitoso tras 3+ intentos fallidos desde la misma IP | `T1110`, `T1078` | **12** |
| `100201` | Suricata IDS | Alerta de red clasificada con prioridad alta (`Priority: 1`) | — | **10** |
| `100203` | Suricata IDS | Detección de reconocimiento con *Nmap Scripting Engine* | `T1046` | **10** |
| `100510` | Squid Proxy | Acceso web bloqueado (`TCP_DENIED` / HTTP `403`) | — | **10** |
| `100511` | Squid Proxy | Reincidencia: 5+ intentos a sitios bloqueados en 60 s | — | **12** |
| `100701` | Wazuh FIM | Creación de un archivo nuevo en `/opt/yara-lab/` | — | **10** |
| `100700` | YARA AR | Coincidencia positiva de firma malware tras escaneo automático | `T1204` | **12** |

### 2.3. Orquestación Automatizada en Shuffle (`Recepcion de alertas`)

![Workflow en Shuffle](docs/img/workflow_shuffle.png)

1. **`Webhook 1` $\rightarrow$ `Shuffle Tools 1`:** Recibe el payload JSON de Wazuh y ejecuta un script de normalización en Python que estandariza campos de red, clasifica si la IP origen es pública o privada (`has_public_ip`) y adjunta contramedidas recomendadas basadas en **MITRE D3FEND**.
2. **`Virustotal v3 1` (Enriquecimiento condicional):** Si el evento involucra una IP pública enrutable, consulta `/api/v3/ip_addresses/{ip}` para obtener detecciones maliciosas, sospechosas, ASN y país de origen. Si la IP es privada, omite la consulta sin interrumpir el flujo.
3. **`Telegram Bot 1`:** Envía una alerta formateada en HTML al canal de operaciones del SOC con severidad, equipo afectado, flujo de red, veredicto de VirusTotal, técnica MITRE ATT&CK y defensa D3FEND.
4. **`GLPI Login` $\rightarrow$ `GLPI Ticket` $\rightarrow$ `GLPI Logout`:** Gestiona el ciclo completo de sesión contra la API REST de GLPI (`initSession`, apertura formal del ticket con toda la evidencia normalizada y cierre explícito mediante `killSession`).
5. **Contención perimetral (`level >= 12`):** Arquitectura preparada para ejecutar bloqueos dinámicos en el perímetro (pfSense/Suricata) ante incidentes críticos.

### 2.4. Despliegue Automatizado con Ansible

Desde el nodo de control `192.168.0.104`, el *playbook* orquestador `wazuh_estaciones.yml` automatiza la instalación y configuración idempotente de agentes en **Linux (`wazuh_linux.yml`)** y **Windows (`wazuh_windows.yml`)**:

* **Detección dinámica LAN vs. WAN:** Evalúa la subred del host administrado y asigna automáticamente `<address>192.168.0.103</address>` para estaciones internas (`192.168.0.0/24`) o `<address>192.168.94.197</address>` (interfaz WAN de pfSense) para equipos en el segmento externo (`192.168.94.0/24`).

---

## 3. Estructura del Repositorio

```text
soc-soar-lab/
├── README.md
├── .gitignore
├── docs/
│   └── img/                                  # Diagramas de topología y capturas del workflow
├── wazuh/
│   ├── ossec.conf                            # Configuración principal de Wazuh Manager (sanitizada)
│   ├── decoders/                             # Decodificadores PCRE2 (pfSense, Suricata, Squid, YARA)
│   ├── rules/                                # Reglas de correlación personalizadas (MITRE ATT&CK)
│   └── integrations/
│       └── custom-shuffle-normalizer         # Integrador Python Wazuh -> Shuffle
├── shuffle/
│   ├── docker/
│   │   ├── docker-compose.yml                # Definición de servicios Shuffle + OpenSearch
│   │   └── .env.example                      # Plantilla de variables de entorno
│   └── workflows/
│       └── recepcion_alertas.json            # Exportación sanitizada del flujo SOAR
└── ansible/
    ├── ansible.cfg
    ├── inventory/                            # Inventario, group_vars y host_vars (sanitizados)
    └── playbooks/
        └── Networking/Estaciones/
            ├── wazuh_estaciones.yml          # Playbook principal con detección de subred
            └── tareas/
                ├── wazuh_linux.yml           # Tareas para agentes Debian/Ubuntu
                └── wazuh_windows.yml         # Tareas para agentes Windows
```

---

## 4. Despliegue Rápido y Sanitización

Todas las credenciales, tokens de API y llaves privadas fueron excluidos o reemplazados por marcadores (`<SHUFFLE_WEBHOOK_ID>`, `<TELEGRAM_BOT_TOKEN>`, `<TELEGRAM_CHAT_ID>`, `<GLPI_APP_TOKEN>`, `<GLPI_USER_TOKEN>`, `<OPENSEARCH_ADMIN_PASSWORD>`).

1. **Shuffle SOAR:** Copiar `shuffle/docker/.env.example` a `.env`, completar `OUTER_HOSTNAME` y contraseñas, ajustar `sysctl -w vm.max_map_count=262144` y levantar con `docker compose up -d`. Importar `shuffle/workflows/recepcion_alertas.json` desde la interfaz web y cargar las credenciales en los nodos HTTP/Telegram/VirusTotal.
2. **Wazuh Manager:** Copiar los bloques de integración, decodificadores y reglas desde `wazuh/ossec.conf`, colocar `custom-shuffle-normalizer` en `/var/ossec/integrations/` con permisos `750` (`root:wazuh`) y reiniciar `wazuh-manager`.
3. **Ansible:** Completar el inventario en `ansible/inventory/` y ejecutar:
   ```bash
   ansible-playbook -i inventory/hosts.ini playbooks/Networking/Estaciones/wazuh_estaciones.yml

---

## 5. Notas de Arquitectura Perimetral (pfSense, Suricata y Squid)

* **Enrutamiento Perimetral y Remediación de Doble NAT:** El borde de red se construyó con un firewall físico **pfSense** (`10.10.10.1`) y un router interno **TP-Link** (`10.10.10.99` / `192.168.0.1`). Dada la topología física disponible en el laboratorio, se remediaron los problemas de conectividad y pérdida de visibilidad de IP origen propios del **doble NAT** mediante enrutamiento estático, reglas de *Port Forwarding* (`1514/tcp`, `1515/tcp`) y la ubicación de los sensores detrás de la traducción. *Nota de diseño: en entornos productivos es preferible evitar el doble NAT (configurando el router interno en modo Bridge/AP o enrutando puro sin NAT) para simplificar el flujo y mantener trazabilidad directa de extremo a extremo.*
* **Inspección de Intrusiones (Suricata IDS):** Desplegado sobre la interfaz interna combinando los conjuntos de reglas de **Emerging Threats (ET Open)** y **Snort**, remitiendo eventos hacia Wazuh SIEM vía Syslog (`UDP/514`).
* **Proxy HTTPS (`Squid Splice / Bump`) y PKI de Dos Niveles:** Configurado en modo **SSL Bump (`splice` / `bump`)** para inspeccionar tráfico cifrado y aplicar control de acceso por dominio. Para agilizar la emisión dinámica de certificados sin exponer la clave principal, se generó una jerarquía PKI local compuesta por una **CA Raíz autofirmada** y una **CA Intermedia** dedicada exclusivamente a firmar rápido los certificados generados al vuelo.
   ```
