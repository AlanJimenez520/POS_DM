const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const pool = require('../config/db');

// ==========================================
// MÓDULO 0: AUTENTICACIÓN Y CONSENTIMIENTO
// ==========================================

const registrarUsuario = async (req, res) => {
    const { nombre, email, password, rol, acepto_terminos, version_aviso } = req.body;

    if (!acepto_terminos) {
        return res.status(400).json({ error: 'Debe aceptar el aviso de privacidad.' });
    }

    if (!nombre || !email || !password) {
        return res.status(400).json({ error: 'Todos los campos son obligatorios.' });
    }

    const connection = await pool.getConnection();

    try {
        const passwordHash = await bcrypt.hash(password, 10);

        await connection.beginTransaction();

        const [userResult] = await connection.execute(
            'INSERT INTO usuarios (nombre, email, password_hash, rol) VALUES (?, ?, ?, ?)',
            [String(nombre).trim(), String(email).trim(), passwordHash, rol || 'Cajero']
        );

        await connection.execute(
            'INSERT INTO consentimientodatos (id_usuario, aviso_privacidad_version, acepto_terminos) VALUES (?, ?, ?)',
            [userResult.insertId, version_aviso || 'v1.0', acepto_terminos ? 1 : 0]
        );

        await connection.commit();
        res.status(201).json({ mensaje: 'Usuario registrado y consentimiento guardado exitosamente.' });
    } catch (error) {
        await connection.rollback();
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'El correo electrónico ya está registrado.' });
        }
        console.error('ERROR EN REGISTRO:', error);
        res.status(500).json({ error: 'Error en el registro del usuario.' });
    } finally {
        connection.release();
    }
};

const login = async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Ingrese correo y contraseña.' });
    }

    try {
        const [users] = await pool.execute(
            'SELECT * FROM usuarios WHERE email = ?',
            [String(email).trim()]
        );
        if (users.length === 0) return res.status(401).json({ error: 'Credenciales inválidas' });

        const usuario = users[0];
        const validPassword = await bcrypt.compare(password, usuario.password_hash);
        if (!validPassword) return res.status(401).json({ error: 'Credenciales inválidas' });

        const token = jwt.sign(
            { id: usuario.id_usuario, id_usuario: usuario.id_usuario, rol: usuario.rol },
            process.env.JWT_SECRET,
            { expiresIn: '8h' }
        );

        res.json({ mensaje: 'Login exitoso', token, rol: usuario.rol });
    } catch (error) {
        console.error('ERROR EN LOGIN:', error);
        res.status(500).json({ error: 'Error en el inicio de sesión.' });
    }
};

// ==========================================
// MÓDULO 1: INVENTARIO (PRODUCTOS)
// ==========================================

const obtenerProductos = async (req, res) => {
    try {
        const [rows] = await pool.execute(
            'SELECT id_producto, codigo_barras, nombre, descripcion, precio, stock FROM productos ORDER BY nombre ASC'
        );
        res.json(rows);
    } catch (error) {
        console.error('Error al obtener productos:', error);
        res.status(500).json({ error: 'Error interno al consultar inventario.' });
    }
};

const buscarProductoPorCodigo = async (req, res) => {
    const { codigo } = req.params;

    if (!codigo || codigo.length > 50 || !/^[a-zA-Z0-9-_]+$/.test(codigo)) {
        return res.status(400).json({ error: 'Código de barras inválido.' });
    }

    try {
        const [rows] = await pool.execute(
            'SELECT id_producto, codigo_barras, nombre, descripcion, precio, stock FROM productos WHERE codigo_barras = ?',
            [codigo]
        );

        if (rows.length === 0) {
            return res.status(404).json({ error: 'Producto no encontrado.' });
        }

        res.json(rows[0]);
    } catch (error) {
        console.error('Error al buscar producto:', error);
        res.status(500).json({ error: 'Error al buscar el producto.' });
    }
};

const crearProducto = async (req, res) => {
    const { codigo_barras, nombre, descripcion, precio, stock } = req.body;

    if (!codigo_barras || !nombre || isNaN(precio) || Number(precio) <= 0 || isNaN(stock) || Number(stock) < 0) {
        return res.status(400).json({ error: 'Datos de producto inválidos o incompletos.' });
    }

    try {
        const [result] = await pool.execute(
            'INSERT INTO productos (codigo_barras, nombre, descripcion, precio, stock) VALUES (?, ?, ?, ?, ?)',
            [
                String(codigo_barras).trim(),
                String(nombre).trim(),
                descripcion ? String(descripcion).trim() : null,
                Number(precio),
                parseInt(stock, 10)
            ]
        );

        res.status(201).json({
            mensaje: 'Producto registrado correctamente.',
            id_producto: result.insertId
        });
    } catch (error) {
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'El código de barras ya está registrado.' });
        }
        console.error('Error al crear producto:', error);
        res.status(500).json({ error: 'Error interno al registrar producto.' });
    }
};

// ==========================================
// MÓDULO 2: GESTIÓN DE CLIENTES
// ==========================================

const obtenerClientes = async (req, res) => {
    try {
        const [rows] = await pool.execute(
            'SELECT id_cliente, nombre, telefono, email, rfc FROM clientes ORDER BY id_cliente ASC'
        );
        res.json(rows);
    } catch (error) {
        console.error('Error al obtener clientes:', error);
        res.status(500).json({ error: 'Error interno al consultar clientes.' });
    }
};

const crearCliente = async (req, res) => {
    const { nombre, telefono, email, rfc } = req.body;

    if (!nombre || String(nombre).trim().length < 2) {
        return res.status(400).json({ error: 'El nombre del cliente es obligatorio.' });
    }

    try {
        const [result] = await pool.execute(
            'INSERT INTO clientes (nombre, telefono, email, rfc) VALUES (?, ?, ?, ?)',
            [
                String(nombre).trim(),
                telefono ? String(telefono).trim() : null,
                email ? String(email).trim() : null,
                rfc ? String(rfc).trim().toUpperCase() : 'XAXX010101000'
            ]
        );

        res.status(201).json({
            mensaje: 'Cliente registrado exitosamente.',
            id_cliente: result.insertId
        });
    } catch (error) {
        console.error('Error al crear cliente:', error);
        res.status(500).json({ error: 'Error interno al registrar cliente.' });
    }
};

// ==========================================
// MÓDULO 3: REGISTRO DE VENTAS (TRANSACCIÓN ACID)
// ==========================================

const registrarVenta = async (req, res) => {
    const { id_cliente, metodo_pago, tipo_cambio_usd, items } = req.body;
    const id_usuario = req.user.id_usuario || req.user.id;

    if (!Array.isArray(items) || items.length === 0) {
        return res.status(400).json({ error: 'El carrito de venta está vacío.' });
    }

    const connection = await pool.getConnection();

    try {
        await connection.beginTransaction();

        let totalMXN = 0;
        const detallesProcesados = [];

        for (const item of items) {
            const idProd = parseInt(item.id_producto, 10);
            const cantidad = parseInt(item.cantidad, 10);

            if (isNaN(idProd) || isNaN(cantidad) || cantidad <= 0) {
                throw new Error('Cantidad o producto inválido en el carrito.');
            }

            const [prodRows] = await connection.execute(
                'SELECT nombre, precio, stock FROM productos WHERE id_producto = ? FOR UPDATE',
                [idProd]
            );

            if (prodRows.length === 0) {
                throw new Error(`El producto con ID ${idProd} no existe.`);
            }

            const producto = prodRows[0];

            if (producto.stock < cantidad) {
                throw new Error(`Stock insuficiente para "${producto.nombre}". Disponible: ${producto.stock}`);
            }

            const precioUnitario = Number(producto.precio);
            const subtotal = precioUnitario * cantidad;
            totalMXN += subtotal;

            detallesProcesados.push({
                id_producto: idProd,
                cantidad,
                precio_unitario: precioUnitario,
                subtotal
            });
        }

        const tasa = Number(tipo_cambio_usd);
        const totalUSD = !isNaN(tasa) && tasa > 0 ? Number((totalMXN / tasa).toFixed(2)) : null;
        const clienteFinal = id_cliente ? parseInt(id_cliente, 10) : 1;

        const [ventaResult] = await connection.execute(
            'INSERT INTO ventas (id_usuario, id_cliente, total_mxn, total_usd, metodo_pago) VALUES (?, ?, ?, ?, ?)',
            [id_usuario, clienteFinal, totalMXN.toFixed(2), totalUSD, metodo_pago || 'Efectivo']
        );

        const idVenta = ventaResult.insertId;

        for (const det of detallesProcesados) {
            await connection.execute(
                'INSERT INTO detalle_ventas (id_venta, id_producto, cantidad, precio_unitario, subtotal) VALUES (?, ?, ?, ?, ?)',
                [idVenta, det.id_producto, det.cantidad, det.precio_unitario, det.subtotal]
            );

            await connection.execute(
                'UPDATE productos SET stock = stock - ? WHERE id_producto = ?',
                [det.cantidad, det.id_producto]
            );
        }

        await connection.commit();

        res.status(201).json({
            mensaje: 'Venta registrada con éxito.',
            ticket: {
                id_venta: idVenta,
                total_mxn: Number(totalMXN.toFixed(2)),
                total_usd: totalUSD,
                metodo_pago: metodo_pago || 'Efectivo',
                articulos: detallesProcesados.length
            }
        });

    } catch (error) {
        await connection.rollback();
        console.error('Transacción abortada (Rollback):', error.message);
        res.status(400).json({ error: error.message || 'Error al procesar la venta.' });
    } finally {
        connection.release();
    }
};

const obtenerHistorialVentas = async (req, res) => {
    try {
        const [rows] = await pool.execute(`
            SELECT v.id_venta, v.total_mxn, v.total_usd, v.metodo_pago, v.fecha_venta,
                   u.nombre AS cajero, c.nombre AS cliente
            FROM ventas v
            INNER JOIN usuarios u ON v.id_usuario = u.id_usuario
            LEFT JOIN clientes c ON v.id_cliente = c.id_cliente
            ORDER BY v.fecha_venta DESC
            LIMIT 30
        `);
        res.json(rows);
    } catch (error) {
        console.error('Error al obtener historial:', error);
        res.status(500).json({ error: 'Error al consultar historial de ventas.' });
    }
};

const actualizarStock = async (req, res) => {
    const idProducto = parseInt(req.params.id, 10);
    const cantidadAgregar = parseInt(req.body.cantidad, 10);

    if (isNaN(idProducto) || idProducto <= 0 || isNaN(cantidadAgregar) || cantidadAgregar <= 0) {
        return res.status(400).json({ error: 'ID de producto o cantidad inválida.' });
    }

    try {
        const [result] = await pool.execute(
            'UPDATE productos SET stock = stock + ? WHERE id_producto = ?',
            [cantidadAgregar, idProducto]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({ error: 'Producto no encontrado.' });
        }

        res.json({ mensaje: 'Stock actualizado correctamente.' });
    } catch (error) {
        console.error('Error al actualizar stock:', error);
        res.status(500).json({ error: 'Error interno al actualizar el stock.' });
    }
};

const eliminarProducto = async (req, res) => {
    const idProducto = parseInt(req.params.id, 10);

    if (isNaN(idProducto) || idProducto <= 0) {
        return res.status(400).json({ error: 'ID de producto inválido.' });
    }

    try {
        const [result] = await pool.execute(
            'DELETE FROM productos WHERE id_producto = ?',
            [idProducto]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({ error: 'Producto no encontrado.' });
        }

        res.json({ mensaje: 'Producto eliminado correctamente.' });
    } catch (error) {
        // Protege la integridad referencial si el producto ya aparece en tickets históricos
        if (error.code === 'ER_ROW_IS_REFERENCED_2' || error.errno === 1451) {
            return res.status(409).json({
                error: 'No se puede eliminar este producto porque ya tiene ventas registradas en el historial.'
            });
        }
        console.error('Error al eliminar producto:', error);
        res.status(500).json({ error: 'Error interno al eliminar el producto.' });
    }
};

// Exportación única de las 9 funciones
module.exports = {
    registrarUsuario,
    login,  
    obtenerProductos,
    buscarProductoPorCodigo,
    actualizarStock,
    eliminarProducto,
    crearProducto,
    obtenerClientes,
    crearCliente,
    registrarVenta,
    obtenerHistorialVentas
};