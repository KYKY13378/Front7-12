const express = require('express');
const { nanoid } = require('nanoid');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const swaggerJsdoc = require('swagger-jsdoc');
const swaggerUi = require('swagger-ui-express');

const app = express();
const port = 3000;

// === JWT КОНФИГУРАЦИЯ ===
const ACCESS_SECRET = 'access_secret_key_2026';
const REFRESH_SECRET = 'refresh_secret_key_2026';
const ACCESS_EXPIRES_IN = '15m';
const REFRESH_EXPIRES_IN = '7d';

// Middleware для парсинга JSON
app.use(express.json());

// Middleware для CORS
app.use(cors({
  origin: "http://localhost:3001",
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));

// Middleware для логирования запросов
app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}][${req.method}] ${req.path}`);
  if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
    console.log('Body:', JSON.stringify(req.body));
  }
  next();
});

// === Имитация базы данных ===
let users = [];
let products = [
  { 
    id: nanoid(6), 
    title: 'Кулич в сахарной пудре', 
    category: 'Пасха', 
    description: 'кулич в сахарной пудре, добавляет нотку сладости в этот праздник', 
    price: 250,
    image: 'https://cdn.food.ru/unsigned/fit/640/480/ce/0/czM6Ly9tZWRpYS9waWN0dXJlcy9yZWNpcGVzLzE5ODQyL2NvdmVycy80Q1hFZzkuanBn.jpg'
  },
  { 
    id: nanoid(6), 
    title: 'Кулич постный', 
    category: 'пасха', 
    description: 'Кулич постный. Оригинальный рецепт, для ценителей классики', 
    price: 200,
    image: 'https://clck.ru/3SinrR'
  },
  { 
    id: nanoid(6), 
    title: 'Кулич в белой глазури', 
    category: 'пасха', 
    description: 'Кулич в белой глазури. тот самый вкус из детсва. Попробовав его, даже атеист станет верующим', 
    price: 320,
    image: 'https://clck.ru/3Sio3i'
  },
  { 
    id: nanoid(6), 
    title: 'Кулич с цукатами', 
    category: 'пасха', 
    description: 'кулич с цукатами. для тех, кто жаждет разнообразия', 
    price: 350,
    image: 'https://clck.ru/3SioDz'
  },
  { 
    id: nanoid(6), 
    title: 'Кулич с карамелью и попкорном', 
    category: 'пасха', 
    description: 'Кулич с карамелью и попкорном. Современная вкусовая бомба. Созданный с учетом потребностей современного общества. Старые традиции в современном виде. Будут довольны все!!', 
    price: 750,
    image: 'https://clck.ru/3SioQY'
  },
];

// === Хранилище refresh-токенов ===
const refreshTokens = new Set();

// === Функции для работы с паролями ===
async function hashPassword(password) {
  const rounds = 10;
  return await bcrypt.hash(password, rounds);
}

async function verifyPassword(password, passwordHash) {
  return await bcrypt.compare(password, passwordHash);
}

// === Функции генерации токенов ===
function generateAccessToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role },
    ACCESS_SECRET,
    { expiresIn: ACCESS_EXPIRES_IN }
  );
}

function generateRefreshToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role },
    REFRESH_SECRET,
    { expiresIn: REFRESH_EXPIRES_IN }
  );
}

// === JWT Middleware для защиты маршрутов ===
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");

  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "Missing or invalid Authorization header" });
  }

  try {
    const payload = jwt.verify(token, ACCESS_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// === Middleware для проверки ролей ===
function roleMiddleware(allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: "Forbidden: insufficient permissions" });
    }
    next();
  };
}

// === Swagger конфигурация ===
const swaggerOptions = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'API RBAC Store',
      version: '1.0.0',
      description: 'API с аутентификацией, ролями и товарами',
    },
    servers: [
      {
        url: `http://localhost:${port}`,
        description: 'Локальный сервер',
      },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'Введите JWT токен в формате: Bearer <token>',
        },
      },
    },
    security: [
      {
        bearerAuth: [],
      },
    ],
  },
  apis: ['./app.js'],
};

const swaggerSpec = swaggerJsdoc(swaggerOptions);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec));

// ==================== AUTH МАРШРУТЫ ====================

app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, first_name, last_name, password, role } = req.body;

    if (!email || !first_name || !last_name || !password) {
      return res.status(400).json({ error: 'email, first_name, last_name и password обязательны' });
    }

    const existingUser = users.find(u => u.email === email);
    if (existingUser) {
      return res.status(400).json({ error: 'Пользователь с таким email уже существует' });
    }

    const passwordHash = await hashPassword(password);
    
    const newUser = {
      id: nanoid(6),
      email,
      first_name,
      last_name,
      password: passwordHash,
      role: role || 'user',
    };

    users.push(newUser);
    res.status(201).json({
      id: newUser.id,
      email: newUser.email,
      first_name: newUser.first_name,
      last_name: newUser.last_name,
      role: newUser.role,
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'email и password обязательны' });
    }

    const user = users.find(u => u.email === email);
    if (!user) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const isValid = await verifyPassword(password, user.password);
    if (!isValid) {
      return res.status(401).json({ error: 'Неверный пароль' });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    refreshTokens.add(refreshToken);

    res.status(200).json({
      accessToken,
      refreshToken,
      user: {
        id: user.id,
        email: user.email,
        first_name: user.first_name,
        last_name: user.last_name,
        role: user.role,
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

app.post('/api/auth/refresh', (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'refreshToken обязателен' });
    }

    if (!refreshTokens.has(refreshToken)) {
      return res.status(401).json({ error: 'Неверный refresh токен' });
    }

    const payload = jwt.verify(refreshToken, REFRESH_SECRET);
    const user = users.find(u => u.id === payload.sub);

    if (!user) {
      return res.status(401).json({ error: 'Пользователь не найден' });
    }

    refreshTokens.delete(refreshToken);

    const newAccessToken = generateAccessToken(user);
    const newRefreshToken = generateRefreshToken(user);

    refreshTokens.add(newRefreshToken);

    res.json({
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
    });
  } catch (err) {
    console.error('Refresh error:', err);
    res.status(401).json({ error: 'Invalid or expired refresh token' });
  }
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  try {
    const userId = req.user.sub;
    const user = users.find(u => u.id === userId);

    if (!user) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    res.json({
      id: user.id,
      email: user.email,
      first_name: user.first_name,
      last_name: user.last_name,
      role: user.role,
    });
  } catch (err) {
    console.error('Me error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

// ==================== USERS МАРШРУТЫ (Admin Only) ====================

app.get('/api/users', authMiddleware, roleMiddleware(['admin']), (req, res) => {
  const usersList = users.map(u => ({
    id: u.id,
    email: u.email,
    first_name: u.first_name,
    last_name: u.last_name,
    role: u.role,
  }));
  res.json(usersList);
});

app.get('/api/users/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
  const user = users.find(u => u.id === req.params.id);
  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }
  res.json({
    id: user.id,
    email: user.email,
    first_name: user.first_name,
    last_name: user.last_name,
    role: user.role,
  });
});

app.put('/api/users/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
  const user = users.find(u => u.id === req.params.id);
  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }

  const { first_name, last_name, role } = req.body;
  if (first_name !== undefined) user.first_name = first_name.trim();
  if (last_name !== undefined) user.last_name = last_name.trim();
  if (role !== undefined) user.role = role;

  res.json({
    id: user.id,
    email: user.email,
    first_name: user.first_name,
    last_name: user.last_name,
    role: user.role,
  });
});

app.delete('/api/users/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
  const index = users.findIndex(u => u.id === req.params.id);
  if (index === -1) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }

  users.splice(index, 1);
  res.status(204).send();
});

// ==================== PRODUCTS МАРШРУТЫ ====================

app.post('/api/products', authMiddleware, roleMiddleware(['seller', 'admin']), (req, res) => {
  try {
    const { title, category, description, price, image } = req.body;

    if (!title || price === undefined) {
      return res.status(400).json({ error: 'title и price обязательны' });
    }

    const newProduct = {
      id: nanoid(6),
      title: title.trim(),
      category: category || '',
      description: description || '',
      price: Number(price),
      image: image || 'https://via.placeholder.com/400x300?text=No+Image',
    };

    products.push(newProduct);
    res.status(201).json(newProduct);
  } catch (err) {
    console.error('Create product error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

app.get('/api/products', (req, res) => {
  res.json(products);
});

app.get('/api/products/:id', (req, res) => {
  try {
    const product = products.find(p => p.id === req.params.id);
    if (!product) {
      return res.status(404).json({ error: 'Товар не найден' });
    }
    res.json(product);
  } catch (err) {
    console.error('Get product error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

app.put('/api/products/:id', authMiddleware, roleMiddleware(['seller', 'admin']), (req, res) => {
  try {
    const product = products.find(p => p.id === req.params.id);
    if (!product) {
      return res.status(404).json({ error: 'Товар не найден' });
    }

    const { title, category, description, price, image } = req.body;
    if (title !== undefined) product.title = title.trim();
    if (category !== undefined) product.category = category;
    if (description !== undefined) product.description = description;
    if (price !== undefined) product.price = Number(price);
    if (image !== undefined) product.image = image;

    res.json(product);
  } catch (err) {
    console.error('Update product error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

app.delete('/api/products/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
  try {
    const index = products.findIndex(p => p.id === req.params.id);
    if (index === -1) {
      return res.status(404).json({ error: 'Товар не найден' });
    }

    products.splice(index, 1);
    res.status(204).send();
  } catch (err) {
    console.error('Delete product error:', err);
    res.status(500).json({ error: 'Internal server error', details: err.message });
  }
});

// 404 для всех остальных маршрутов
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Глобальный обработчик ошибок
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// Запуск сервера
app.listen(port, () => {
  console.log(`Сервер запущен на http://localhost:${port}`);
  console.log(`Swagger UI доступен по адресу http://localhost:${port}/api-docs`);
});