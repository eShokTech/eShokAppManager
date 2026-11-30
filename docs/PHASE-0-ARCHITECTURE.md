# Fase 0: arquitectura del sistema

**Proyecto:** eShok App Manager  
**Estado:** propuesta técnica para revisión  
**Alcance:** exclusivamente los cinco pilares aprobados.

## 1. Propósito

Centralizar conectividad, administración, licenciamiento, detección de integridad y soporte para las aplicaciones del ecosistema eShok. Cada producto se integra una vez con un contrato común y queda administrado desde la misma plataforma.

## 2. Componentes y responsabilidades

### 2.1 Servicio central

Servicio siempre disponible para las operaciones que no deben depender de que la PC del usuario esté encendida.

Responsabilidades:
- API HTTPS autenticada.
- Identidad, sesiones, roles y permisos.
- Autoridad de licencias y estado de revocación.
- Señalización para establecer conexiones entre nodos.
- Registro de eventos de seguridad y auditoría.
- Recepción y seguimiento de tickets de soporte.
- Enrutamiento de comandos autorizados hacia la PC cuando esté conectada.

No ejecutará comandos arbitrarios enviados por clientes. Cada operación tendrá un tipo permitido, validación de parámetros y autorización.

### 2.2 Aplicación de escritorio

Se separa en dos procesos:

- **Interfaz de administración:** configuración, estado, licencias, conexiones, alertas y tickets.
- **Servicio Windows:** agente de fondo, conexión saliente autenticada al servicio central, gestión de componentes locales y puente con aplicaciones instaladas.

El servicio local escuchará únicamente en loopback o en interfaces expresamente habilitadas. No se abrirán puertos públicos por defecto ni se requerirá configurar port forwarding en el router.

### 2.3 Aplicación móvil

Cliente Flutter para administración remota. Se autentica con el servicio central y solicita operaciones según el rol del usuario. Para controlar la PC, el backend entrega la solicitud al agente de esa PC si está conectada. La app móvil no tendrá secretos de firma de licencias.

### 2.4 Aplicaciones eShok integradas

Cada aplicación incorporará un adaptador/SDK pequeño y versionado para:
- Identificar producto, instalación y versión.
- Solicitar o comprobar el estado de licencia.
- Verificar firmas localmente con la clave pública.
- Enviar eventos técnicos permitidos.
- Crear solicitudes de soporte con consentimiento.
- Establecer sesiones autorizadas cuando una función del producto lo requiera.

## 3. Topología de comunicación

1. PC y móvil inician conexiones salientes TLS hacia el servicio central.
2. El backend autentica cada dispositivo y valida permisos.
3. Para una operación remota, el backend enruta una orden tipada al agente PC.
4. Para tráfico directo entre aplicaciones/nodos, la señalización negocia WebRTC.
5. STUN ayuda a descubrir rutas; TURN retransmite tráfico cuando la conexión P2P no es viable.

**Límite técnico:** STUN no garantiza conectividad en todas las redes. Para cumplir el requisito de funcionamiento entre redes restrictivas se necesita TURN como respaldo. El uso de TURN puede generar coste de ancho de banda.

## 4. Flujos principales

### Administración remota
Móvil → API central → autorización/auditoría → agente PC → operación permitida → resultado → móvil.

### Licenciamiento
Administrador autorizado → autoridad central → licencia firmada → aplicación cliente verifica firma → validación de estado y política de vigencia.

### Seguridad
Agente/aplicación → evento estructurado → servicio central → correlación y evaluación → alerta administrativa. Una señal aislada no debe provocar un bloqueo automático irreversible.

### Soporte
Usuario autoriza el reporte → aplicación recopila diagnóstico permitido → backend crea ticket → administrador revisa y responde → cierre documentado.

## 5. Datos principales

- **Account:** identidad de usuario.
- **Role / Permission:** permisos asignables.
- **Product:** producto eShok registrado.
- **Installation:** instalación identificada de un producto.
- **Device:** equipo que participa en la plataforma.
- **License:** licencia, titular, producto, estado y política.
- **LicenseActivation:** activaciones y dispositivos autorizados.
- **Node:** agente PC o instancia conectada.
- **ConnectionSession:** sesión de comunicación y su estado.
- **SecurityEvent:** evento técnico o posible manipulación.
- **SupportTicket:** reporte, estado, prioridad, mensajes y resolución.
- **AuditEvent:** actor, acción, objetivo, fecha y resultado.

## 6. Disponibilidad y desconexión

- La administración central y la gestión de licencias deben seguir disponibles aunque la PC esté apagada.
- Las acciones que requieren acceso a recursos locales quedan pendientes o muestran que el nodo está desconectado.
- La validación offline tendrá una ventana de gracia configurable por política de licencia; su duración queda pendiente de decisión.
- La pérdida de conexión no se interpretará automáticamente como manipulación.

## 7. Límites de alcance

Esta fase no incluye módulos comerciales, inventario, analítica empresarial, actualizador general, gestor de dispositivos independiente ni otros productos fuera de los cinco pilares. Los elementos técnicos internos necesarios para esos pilares sí están contemplados.

## 8. Criterios de salida de Fase 0

- Responsabilidades de PC, móvil y servicio central sin solapamientos ambiguos.
- Flujos de autenticación, administración, licencias, seguridad y soporte documentados.
- Contratos API versionados y política de errores definida.
- Modelo de datos inicial y modelo de amenazas revisables.
- Decisiones pendientes registradas antes de comenzar la Fase 1.
