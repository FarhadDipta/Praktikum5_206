const express = require('express')
const path = require('path')
const crypto = require('crypto')
const { Sequelize, DataTypes } = require('sequelize')
const app = express()
const port = 3000

// Middleware untuk parse JSON
app.use(express.json())

// Serve static files
app.use(express.static(path.join(__dirname, 'public')))

// Store data (in-memory for users; API keys persisted with Sequelize)
const users = new Map()

// Initialize Sequelize (SQLite)
const sequelize = new Sequelize({
  dialect: 'sqlite',
  storage: path.join(__dirname, 'database.sqlite'),
  logging: false
})

// Define ApiKey model
const ApiKey = sequelize.define('ApiKey', {
  id: {
    type: DataTypes.STRING,
    primaryKey: true
  },
  name: {
    type: DataTypes.STRING,
    allowNull: true
  },
  key: {
    type: DataTypes.TEXT,
    allowNull: false
  },
  createdAt: {
    type: DataTypes.DATE,
    allowNull: false
  },
  status: {
    type: DataTypes.STRING,
    allowNull: false,
    defaultValue: 'active'
  }
}, {
  tableName: 'api_keys',
  timestamps: false
})

// Hash password dengan crypto
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex')
  const hash = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512').toString('hex')
  return salt + ':' + hash
}

// Verify password
function verifyPassword(password, storedHash) {
  const parts = storedHash.split(':')
  const salt = parts[0]
  const hash = parts[1]
  const hashVerify = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512').toString('hex')
  return hash === hashVerify
}

// Generate token
function generateToken() {
  return crypto.randomBytes(32).toString('hex')
}

// Home route
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'))
})

// Generate API Key
app.post('/api/generate-key', async (req, res) => {
  try {
    const apiName = req.body.apiName
    const apiKey = 'sk_' + crypto.randomBytes(32).toString('hex')
    const keyId = crypto.randomBytes(8).toString('hex')

    const createdAt = new Date()

    // Persist to database
    const created = await ApiKey.create({
      id: keyId,
      name: apiName || `API Key ${createdAt.toLocaleDateString()}`,
      key: apiKey,
      createdAt: createdAt,
      status: 'active'
    })

    res.json({
      success: true,
      message: 'API Key berhasil dibuat',
      data: {
        id: created.id,
        name: created.name,
        apiKey: created.key,
        createdAt: created.createdAt,
        status: created.status
      }
    })
  } catch (error) {
    console.error('generate-key error:', error)
    res.status(500).json({success: false, message: 'Error saat membuat API Key', error: error.message})
  }
})

// Get all keys
app.get('/api/keys', async (req, res) => {
  try {
    const rows = await ApiKey.findAll({ order: [['createdAt', 'DESC']] })
    const keys = rows.map(key => ({
      id: key.id,
      name: key.name,
      keyPreview: key.key.substring(0, 10) + '...' + key.key.substring(key.key.length - 4),
      createdAt: key.createdAt,
      status: key.status
    }))
    res.json({success: true, data: keys, total: keys.length})
  } catch (error) {
    console.error('get /api/keys error:', error)
    res.status(500).json({success: false, message: 'Error saat mengambil daftar API Keys', error: error.message})
  }
})

// Register user
app.post('/api/register', (req, res) => {
  try {
    const email = req.body.email
    const password = req.body.password
    const name = req.body.name
    
    if (!email || !password || !name) {
      return res.status(400).json({success: false, message: 'Email, password, dan name diperlukan'})
    }
    
    let userExists = false
    for (let user of users.values()) {
      if (user.email === email) {
        userExists = true
        break
      }
    }
    
    if (userExists) {
      return res.status(400).json({success: false, message: 'Email sudah terdaftar'})
    }
    
    const userId = crypto.randomBytes(8).toString('hex')
    const hashedPassword = hashPassword(password)
    
    const userData = {
      id: userId,
      email: email,
      name: name,
      password: hashedPassword,
      createdAt: new Date().toISOString(),
      verified: false
    }
    
    users.set(userId, userData)
    
    res.json({
      success: true,
      message: 'Registrasi berhasil',
      data: {id: userId, email: email, name: name, createdAt: userData.createdAt}
    })
  } catch (error) {
    res.status(500).json({success: false, message: 'Error', error: error.message})
  }
})

// Login user
app.post('/api/login', (req, res) => {
  try {
    const email = req.body.email
    const password = req.body.password
    
    if (!email || !password) {
      return res.status(400).json({success: false, message: 'Email dan password diperlukan'})
    }
    
    let user = null
    for (let u of users.values()) {
      if (u.email === email) {
        user = u
        break
      }
    }
    
    if (!user || !verifyPassword(password, user.password)) {
      return res.status(401).json({success: false, message: 'Email atau password salah'})
    }
    
    const token = generateToken()
    
    res.json({
      success: true,
      message: 'Login berhasil',
      data: {id: user.id, email: user.email, name: user.name, token: token, loginAt: new Date().toISOString()}
    })
  } catch (error) {
    res.status(500).json({success: false, message: 'Error', error: error.message})
  }
})

// Get all users
app.get('/api/users', (req, res) => {
  try {
    const allUsers = Array.from(users.values()).map(user => ({
      id: user.id,
      email: user.email,
      name: user.name,
      createdAt: user.createdAt,
      verified: user.verified
    }))
    res.json({success: true, data: allUsers, total: allUsers.length})
  } catch (error) {
    res.status(500).json({success: false, message: 'Error', error: error.message})
  }
})

// Encrypt data
app.post('/api/encrypt', (req, res) => {
  try {
    const data = req.body.data
    const algorithm = req.body.algorithm || 'aes-256-cbc'
    
    if (!data) {
      return res.status(400).json({success: false, message: 'Data diperlukan'})
    }
    
    const iv = crypto.randomBytes(16)
    const key = crypto.scryptSync(process.env.SECRET_KEY || 'default-secret-key', 'salt', 32)
    const cipher = crypto.createCipheriv(algorithm, key, iv)
    
    let encrypted = cipher.update(data, 'utf8', 'hex')
    encrypted += cipher.final('hex')
    
    res.json({
      success: true,
      message: 'Data berhasil dienkripsi',
      data: {encrypted: encrypted, iv: iv.toString('hex'), algorithm: algorithm}
    })
  } catch (error) {
    res.status(400).json({success: false, message: 'Error', error: error.message})
  }
})

// Hash data
app.post('/api/hash', (req, res) => {
  try {
    const data = req.body.data
    const algorithm = req.body.algorithm || 'sha256'
    
    if (!data) {
      return res.status(400).json({success: false, message: 'Data diperlukan'})
    }
    
    const hash = crypto.createHash(algorithm)
    hash.update(data)
    const hashedData = hash.digest('hex')
    
    res.json({
      success: true,
      message: 'Data berhasil di-hash',
      data: {original: data, hash: hashedData, algorithm: algorithm}
    })
  } catch (error) {
    res.status(400).json({success: false, message: 'Error', error: error.message})
  }
})

// Fallback
app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'))
})

// Start server
// Sync database and start server
sequelize.sync().then(() => {
  app.listen(port, () => {
    console.log('🚀 Server berjalan di http://localhost:' + port)
    console.log('📄 Database synced (SQLite)')
    console.log('\n📋 Available endpoints:')
    console.log('   POST /api/generate-key - Generate API key')
    console.log('   GET  /api/keys - Get all keys')
    console.log('   POST /api/register - Register user')
    console.log('   POST /api/login - Login user')
    console.log('   GET  /api/users - Get all users')
    console.log('   POST /api/encrypt - Encrypt data')
    console.log('   POST /api/hash - Hash data')
  })
}).catch(err => {
  console.error('Failed to sync database:', err)
})
