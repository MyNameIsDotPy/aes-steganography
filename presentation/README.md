# Presentación final · Criptografía

`Presentacion_Esteganografia_AES.html` es autocontenida (imágenes incrustadas): ábrela en cualquier navegador, sin internet.
Las fotos y el HTML compilado **no se versionan** (`.gitignore`); se generan en local con los pasos de abajo.
`←` `→` para avanzar, `F` pantalla completa, pasa el cursor por los ⓘ para ver detalles.

Integrantes: Juan David Guarnizo, Fabian Andres Rozo Rodriguez, Angel Avendaño · 10 de diciembre de 2026.

Para regenerarla:

```sh
python3 src/recolor.py <carpeta-con-las-fotos-originales> src/img   # filtro a la paleta + WebP
python3 src/build.py src/deck.html src/img Presentacion_Esteganografia_AES.html
```
