// ============================================================================
// EVIDENCIA: GA7-220501096-AA5-EV01 - Diseño y desarrollo de servicios web
// Descripción: Servicio Web REST para Registro e Inicio de Sesión
// ============================================================================

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 3000;
const JWT_SECRET = 'clave_secreta_sena';

// Middleware para recibir datos en formato JSON
app.use(express.json());

// Base de datos temporal simulada en memoria
const usuariosDB = [];

// ----------------------------------------------------------------------------
// ENDPOINT 1: REGISTRO DE USUARIO
// ----------------------------------------------------------------------------
app.post('/api/auth/register', async (req, res) => {
    const { usuario, contrasena } = req.body;

    // Validar que vengan ambos campos
    if (!usuario || !contrasena) {
        return res.status(400).json({ ok: false, mensaje: "Usuario y contraseña requeridos." });
    }

    // Verificar si ya existe
    const existe = usuariosDB.find(u => u.usuario === usuario);
    if (existe) {
        return res.status(400).json({ ok: false, mensaje: "El usuario ya existe." });
    }

    // Encriptar la contraseña por seguridad
    const salt = await bcrypt.genSalt(10);
    const contrasenaEncriptada = await bcrypt.hash(contrasena, salt);

    // Guardar usuario
    const nuevoUsuario = { id: usuariosDB.length + 1, usuario, contrasena: contrasenaEncriptada };
    usuariosDB.push(nuevoUsuario);

    return res.status(201).json({ ok: true, mensaje: "Usuario registrado con éxito." });
});

// ----------------------------------------------------------------------------
// ENDPOINT 2: INICIO DE SESIÓN (LOGIN)
// ----------------------------------------------------------------------------
app.post('/api/auth/login', async (req, res) => {
    const { usuario, contrasena } = req.body;

    if (!usuario || !contrasena) {
        return res.status(400).json({ ok: false, mensaje: "Error en la autenticación: Faltan datos." });
    }

    // Buscar el usuario
    const usuarioEncontrado = usuariosDB.find(u => u.usuario === usuario);
    if (!usuarioEncontrado) {
        return res.status(401).json({ ok: false, mensaje: "Error en la autenticación: Usuario no existe." });
    }

    // Validar la contraseña encriptada
    const contrasenaValida = await bcrypt.compare(contrasena, usuarioEncontrado.contrasena);
    if (!contrasenaValida) {
        return res.status(401).json({ ok: false, mensaje: "Error en la autenticación: Contraseña incorrecta." });
    }

    // Si la autenticación es correcta, generar Token
    const token = jwt.sign({ id: usuarioEncontrado.id, usuario: usuarioEncontrado.usuario }, JWT_SECRET, { expiresIn: '1h' });

    return res.status(200).json({
        ok: true,
        mensaje: "Autenticación satisfactoria.",
        token
    });
});

// Iniciar el servidor
app.listen(PORT, () => {
    console.log(`Servidor iniciado en http://localhost:${PORT}`);
});