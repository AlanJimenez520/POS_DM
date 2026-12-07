const express = require('express');
const router = express.Router();
const verificarToken = require('../middlewares/authMiddleware');
const {
    registrarUsuario,
    login,
    obtenerProductos,
    buscarProductoPorCodigo,
    crearProducto,
    actualizarStock,
    eliminarProducto,
    obtenerClientes,
    crearCliente,
    registrarVenta,
    obtenerHistorialVentas
} = require('../controllers/authController');

// Endpoints de registro y login
router.post('/register', registrarUsuario);
router.post('/login', login);

// Rutas de Productos (Inventario)
router.get('/productos', verificarToken, obtenerProductos);
router.get('/productos/:codigo', verificarToken, buscarProductoPorCodigo);
router.post('/productos', verificarToken, crearProducto);
router.patch('/productos/:id/stock', verificarToken, actualizarStock);
router.delete('/productos/:id', verificarToken, eliminarProducto);

// Rutas de Clientes
router.get('/clientes', verificarToken, obtenerClientes);
router.post('/clientes', verificarToken, crearCliente);

// Rutas de Ventas
router.post('/ventas', verificarToken, registrarVenta);
router.get('/ventas', verificarToken, obtenerHistorialVentas);

module.exports = router;