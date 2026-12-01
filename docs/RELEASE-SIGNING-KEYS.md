# Registro de claves públicas de firma

Este archivo es el registro de confianza versionado para las claves públicas que
los clientes eShok fijan en sus compilaciones. Los clientes no deben adoptar una
clave nueva únicamente porque la reciba desde el endpoint de licencias.

## Clave inicial de desarrollo e integración

- Estado: activa para pruebas e integración inicial de eShokFix.
- Algoritmo: Ed25519.
- Identificador: `3f2e657a6554c522`.
- Clave pública Base64: `HavTjwX0oZ6cc+i9U6u2oxcKnSjnTx3zW71nEjBMXTc=`.
- Producto previsto: `eshokfix`.
- Fuente de registro: clave pública de la autoridad local App Manager en
  `127.0.0.1:8787`, contrastada con el identificador SHA-256 derivado de sus
  32 bytes.

La huella se obtiene tomando los primeros 8 bytes del SHA-256 de la clave
pública. Para esta clave, el resultado es
`3f2e657a6554c522`.

## Reglas de rotación

1. La clave privada permanece en la PC de autoridad, protegida por DPAPI y ACL.
2. La clave pública puede incluirse en los clientes; no es un secreto.
3. Toda rotación exige generar una nueva entrada con fecha, motivo y estado,
   actualizar el pin de los productos y coordinar la transición antes de retirar
   la clave anterior.
4. No crear automáticamente una clave nueva si falta la privada actual.
5. Esta entrada es el pin inicial de desarrollo/integración. Antes de una
   distribución comercial, confirmar la custodia y respaldo de la clave privada
   y congelar la clave de release.

