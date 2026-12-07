const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const verificarToken = require('../middlewares/authMiddleware');
const {
    obtenerProductos,
    buscarProductoPorCodigo,
    crearProducto,
    obtenerClientes,
    crearCliente,
    registrarVenta,
    obtenerHistorialVentas
} = require('../controllers/authController');

// Endpoints de registro y login
router.post('/register', authController.registrarUsuario);
router.post('/login', authController.login);

// Todas las rutas requieren autenticación JWT válida
router.get('/productos', verificarToken, obtenerProductos);
router.get('/productos/:codigo', verificarToken, buscarProductoPorCodigo);
router.post('/productos', verificarToken, crearProducto);

router.get('/clientes', verificarToken, obtenerClientes);
router.post('/clientes', verificarToken, crearCliente);

router.post('/ventas', verificarToken, registrarVenta);
router.get('/ventas', verificarToken, obtenerHistorialVentas);

module.exports = router;


module.exports = router;


