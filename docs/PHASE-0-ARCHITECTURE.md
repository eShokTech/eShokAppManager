# Fase 0: arquitectura del sistema

**Proyecto:** eShok App Manager  
**Estado:** decisiones base aprobadas para diseño  
**Restricción principal:** todo el backend y los datos residen en la PC del administrador. Presupuesto de infraestructura: $0 MXN.  
**Alcance:** exclusivamente los cinco pilares acordados.

## 1. Decisión arquitectónica principal

La PC será el servidor central real. No habrá VPS, backend cloud, base de datos alojada, servicio SaaS obligatorio ni relay de pago. El servicio de Windows instalado en la PC alojará la API, la autoridad de licencias, la señalización, los registros y el centro de soporte.

La aplicación móvil será un cliente remoto. No almacenará la autoridad de licencias ni será un servidor. Cuando la PC esté apagada, sin internet o el servicio detenido, las funciones centrales no estarán disponibles. Esta es una consecuencia aceptada de mantener todo en la PC y no pagar infraestructura.

## 2. Componentes

### 2.1 PC: servidor central e interfaz

**Servicio Windows**
- API local y remota basada en FastAPI.
- Autoridad de licencias y firma Ed25519.
- Base de datos SQLite en disco local.
- Gestión de cuentas, roles, sesiones y dispositivos.
- Señalización de conexiones.
- Registro de auditoría y eventos de seguridad.
- Tickets y diagnósticos de soporte.
- Puente de integración con aplicaciones eShok.
- Cola de comandos remotos tipados.

**Interfaz de escritorio**
- Consola de administración.
- Estado del servidor y conectividad.
- Gestión de licencias y activaciones.
- Alertas, eventos y tickets.
- Configuración y copias de seguridad de la base de datos.

La interfaz no será el servidor. Cerrar la ventana no debe detener el servicio Windows.

### 2.2 Aplicación móvil

Cliente Flutter para Android. Se conectará directamente a la API alojada en la PC. Permitirá las mismas operaciones administrativas autorizadas que correspondan a su rol, incluyendo licencias, estado del servidor, alertas y soporte.

El acceso remoto exige que la PC esté encendida, conectada a internet y que el servicio esté funcionando. Para acceso fuera de la red local se necesitará una ruta entrante desde internet, normalmente mediante reenvío de puerto en el router o IPv6 público.

### 2.3 Aplicaciones eShok integradas

Cada producto incorpora un adaptador versionado para:
- Identidad de producto e instalación.
- Activación y validación de licencia.
- Verificación local de firmas con clave pública.
- Reporte de errores e integridad.
- Creación de tickets con consentimiento.
- Comunicación autorizada con otros componentes eShok.

## 3. Conectividad local y remota

### En la misma red
La aplicación móvil descubre o configura la dirección LAN de la PC y se conecta a la API mediante HTTPS. La conexión local no requiere internet, aunque sí que ambos dispositivos estén en la misma red.

### Desde otra red
La PC debe ser alcanzable desde internet. La ruta recomendada sin coste de hosting es:
1. Configurar reenvío de un único puerto HTTPS en el router hacia la PC.
2. Usar IPv4 pública o IPv6 pública enrutable.
3. Usar DNS dinámico gratuito si la IP cambia, sujeto a las condiciones del proveedor elegido.
4. Instalar un certificado TLS válido gratuito, por ejemplo mediante Let's Encrypt, si se dispone de dominio/nombre y validación compatibles.
5. Exigir autenticación fuerte, permisos mínimos y protección contra intentos repetidos.

No se habilitará acceso remoto si no se puede proteger con TLS y autenticación. Nunca se expondrá SQLite ni el puerto interno de administración directamente.

### Limitación de NAT/CGNAT
Si el proveedor de internet utiliza CGNAT y no ofrece IPv6 público ni una opción gratuita de IP pública, el acceso entrante desde otra red no se puede garantizar sin un relay o servidor externo. No se prometerá conectividad universal bajo el requisito de $0.

WebRTC/STUN puede probar una conexión P2P directa entre pares, pero no resuelve todos los tipos de NAT. No se contratará TURN ni se dependerá de un relay de terceros. Cuando la ruta directa no sea posible, se mostrará claramente que el nodo no es alcanzable.

## 4. Stack decidido

| Área | Tecnología |
|---|---|
| Servicio/API | Python + FastAPI |
| Servicio Windows | Python empaquetado/instalado como servicio |
| Interfaz PC | PySide6 |
| Aplicación móvil | Flutter |
| Base de datos | SQLite con WAL y copias de seguridad |
| Firma de licencias | Ed25519 |
| Transporte API | HTTPS |
| Eventos en vivo | WebSocket sobre conexión autenticada |
| Conexión P2P opcional | WebRTC + STUN, sin promesa de éxito universal |
| Pruebas | pytest y pruebas de integración |

Se priorizan tecnologías gratuitas y de código abierto. No se requiere suscripción ni infraestructura de pago. Los costes de electricidad, internet, dominio opcional y hardware existente no son costes de software y no están incluidos en la garantía de $0.

## 5. Datos principales

- Account, Role, Permission.
- Product, Installation, Device.
- License, LicenseActivation.
- ServerNode, ConnectionSession.
- SecurityEvent, AuditEvent.
- SupportTicket, SupportMessage, DiagnosticAttachment.

SQLite será la fuente de verdad local. Se aplicarán transacciones, claves foráneas, migraciones versionadas y copias de seguridad verificables. No se permitirá acceso remoto directo al archivo de base de datos.

## 6. Flujos

### Administración remota
Móvil → HTTPS → API en PC → autenticación y autorización → operación permitida → auditoría → respuesta móvil.

### Licenciamiento
Administrador en PC o móvil → autoridad local en PC → licencia firmada → aplicación cliente verifica Ed25519 → validación del estado cuando la PC esté disponible.

### Seguridad
Aplicación/servicio → evento firmado o autenticado → motor local de evaluación → registro → alerta en PC y móvil cuando exista conexión.

### Soporte
Usuario → ticket en API de la PC → registro local → revisión administrativa → respuesta y cierre.

## 7. Disponibilidad y modo offline

- La PC debe permanecer encendida para que la autoridad central y el acceso remoto estén disponibles.
- En la LAN, el móvil puede conectarse sin depender de un proveedor cloud.
- Fuera de la LAN, se requiere una ruta entrante viable.
- Las aplicaciones podrán verificar offline una licencia firmada y un permiso de uso con expiración definida.
- Decisión inicial: gracia offline de 7 días después de la última validación satisfactoria, configurable por producto. Las licencias de prueba o revocadas pueden tener reglas más estrictas.
- Una revocación no llegará a un cliente desconectado hasta su siguiente sincronización; este límite se documentará al usuario.

## 8. Seguridad

- Clave privada Ed25519 solo en la PC servidor, protegida por permisos del sistema operativo y copia de seguridad cifrada controlada por el administrador.
- Clave pública integrada en clientes.
- Contraseñas con Argon2id; tokens aleatorios, expirables y revocables.
- MFA TOTP para cuentas administrativas.
- Rate limiting, bloqueo temporal progresivo y auditoría.
- TLS obligatorio para conexiones remotas.
- Comandos remotos tipados, con expiración y protección contra repetición. Nunca shell genérico.
- Detección basada en múltiples señales; no bloquear permanentemente por un solo indicador.

## 9. Cero costes: alcance real

No se utilizarán VPS, servicios cloud de pago, bases de datos administradas, APIs de pago, TURN de pago ni licencias comerciales obligatorias. Se utilizarán software libre, servicios del propio sistema operativo y hardware/internet ya disponibles.

El requisito de $0 significa cero coste adicional obligatorio de infraestructura y software. No elimina los límites del ISP, la necesidad de PC encendida ni los posibles costes opcionales de dominio o hardware.

## 10. Criterios de salida de Fase 0

- Arquitectura PC-céntrica documentada.
- Stack y almacenamiento definidos.
- Flujos LAN y acceso remoto documentados con sus límites.
- Modelo de licencias, autenticación y soporte definido.
- Decisiones y riesgos registrados.
- Contratos API actualizados para servidor alojado en PC.
