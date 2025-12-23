require('dotenv').config()
const express = require('express')
const cors = require('cors')
const mongoose = require('mongoose')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const app = express()

app.use(cors({ origin: '*', credentials: false }))
app.use(express.json())

mongoose
  .connect(process.env.MONGO_URI, { serverSelectionTimeoutMS: 5000 })
  .then(() => console.log('MongoDB connected'))
  .catch((err) => {
    console.error('MongoDB connection error:', err.message)
    process.exit(1)
  })

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['admin', 'user'], default: 'user' },
    department: { type: String, trim: true },
    salary: { type: String, trim: true },
    leave: { type: String, trim: true },
    avatarUrl: { type: String, trim: true, default: '' },
    paymentMethod: {
      method: { type: String, enum: ['bkash', 'nagad', 'bank'] },
      bkashNumber: { type: String, trim: true },
      nagadNumber: { type: String, trim: true },
      bankName: { type: String, trim: true },
      accountNumber: { type: String, trim: true },
      branch: { type: String, trim: true },
      addedAt: { type: Date },
    },
    paymentMethodLocked: { type: Boolean, default: false },
  },
  { timestamps: true }
)
const User = mongoose.model('User', userSchema)

// Optional: seed or enforce an admin by email if configured
if (process.env.ADMIN_EMAIL) {
  User.updateOne({ email: process.env.ADMIN_EMAIL }, { $set: { role: 'admin' } })
    .then((res) => {
      if (res.modifiedCount > 0) console.log(`Seeded admin role for ${process.env.ADMIN_EMAIL}`)
    })
    .catch((err) => console.warn('Admin seeding warning:', err.message))
}

// Controlled setup endpoint to promote/demote a user role using a setup key
app.post('/api/auth/setup/role', async (req, res) => {
  try {
    const setupKey = req.headers['x-setup-key']
    if (!process.env.ADMIN_SETUP_KEY || setupKey !== process.env.ADMIN_SETUP_KEY) {
      return res.status(403).json({ message: 'Forbidden' })
    }
    const { email, role } = req.body
    if (!email || !role || !['admin', 'user'].includes(role)) {
      return res.status(400).json({ message: 'Valid email and role required' })
    }
    const result = await User.updateOne({ email }, { $set: { role } })
    if (result.matchedCount === 0) return res.status(404).json({ message: 'User not found' })
    return res.json({ message: 'Role updated', email, role })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

function auth(req, res, next) {
  const authHeader = req.headers['authorization']
  const token = authHeader && authHeader.split(' ')[1]
  if (!token) return res.status(401).json({ message: 'No token provided' })
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET)
    req.user = decoded
    next()
  } catch (err) {
    return res.status(401).json({ message: 'Invalid token' })
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Forbidden' })
  }
  next()
}

app.get('/api/health', (req, res) => res.json({ status: 'ok' }))

app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, role, department, salary, leave } = req.body
    if (!name || !email || !password) {
      return res.status(400).json({ message: 'Name, email, and password required' })
    }
    const existing = await User.findOne({ email })
    if (existing) return res.status(409).json({ message: 'Email already registered' })
    const hashed = await bcrypt.hash(password, 10)
    const normalizedRole = role === 'admin' ? 'admin' : 'user'
    const user = await User.create({
      name,
      email,
      password: hashed,
      role: normalizedRole,
      department: department || undefined,
      salary: salary || undefined,
      leave: leave || undefined,
    })
    return res.status(201).json({
      message: 'User registered',
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        department: user.department || null,
        salary: user.salary || null,
        leave: user.leave || null,
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body
    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password required' })
    }
    const user = await User.findOne({ email })
    if (!user) return res.status(401).json({ message: 'Invalid credentials' })
    const match = await bcrypt.compare(password, user.password)
    if (!match) return res.status(401).json({ message: 'Invalid credentials' })
    const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' })
    return res.json({
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        department: user.department || null,
        salary: user.salary || null,
        leave: user.leave || null,
        avatarUrl: user.avatarUrl || '',
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

app.get('/api/auth/me', auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password')
    if (!user) return res.status(404).json({ message: 'User not found' })
    return res.json({ user })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Set salary payment method (one-time, user locked after save)
app.post('/api/users/me/payment-method', auth, async (req, res) => {
  try {
    const { method, bkashNumber, nagadNumber, bankName, accountNumber, branch } = req.body
    if (!method || !['bkash', 'nagad', 'bank'].includes(method)) {
      return res.status(400).json({ message: 'Valid method required: bkash, nagad, or bank' })
    }
    const user = await User.findById(req.user.id)
    if (!user) return res.status(404).json({ message: 'User not found' })
    if (user.paymentMethodLocked || (user.paymentMethod && user.paymentMethod.method)) {
      return res.status(409).json({ message: 'Payment method already set and locked' })
    }
    const payload = { method, addedAt: new Date() }
    if (method === 'bkash') {
      if (!bkashNumber || !bkashNumber.trim()) return res.status(400).json({ message: 'bKash number required' })
      payload.bkashNumber = bkashNumber.trim()
    } else if (method === 'nagad') {
      if (!nagadNumber || !nagadNumber.trim()) return res.status(400).json({ message: 'Nagad number required' })
      payload.nagadNumber = nagadNumber.trim()
    } else if (method === 'bank') {
      if (!bankName || !accountNumber) return res.status(400).json({ message: 'Bank name and account number required' })
      payload.bankName = (bankName || '').trim()
      payload.accountNumber = (accountNumber || '').trim()
      if (branch) payload.branch = branch.trim()
    }
    user.paymentMethod = payload
    user.paymentMethodLocked = true
    await user.save()
    const result = await User.findById(req.user.id).select('-password')
    return res.status(201).json({ message: 'Payment method saved', user: result })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Set or clear my profile avatar image URL
app.post('/api/users/me/avatar', auth, async (req, res) => {
  try {
    const { avatarUrl } = req.body || {}
    const updated = await User.findByIdAndUpdate(
      req.user.id,
      { $set: { avatarUrl: String(avatarUrl || '') } },
      { new: true }
    ).select('-password')
    if (!updated) return res.status(404).json({ message: 'User not found' })
    return res.json({ message: 'Avatar updated', user: updated })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Admin override: set or edit a user's payment method
app.patch('/api/users/:id/payment-method', auth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params
    const { method, bkashNumber, nagadNumber, bankName, accountNumber, branch } = req.body
    if (!method || !['bkash', 'nagad', 'bank'].includes(method)) {
      return res.status(400).json({ message: 'Valid method required: bkash, nagad, or bank' })
    }
    const user = await User.findById(id)
    if (!user) return res.status(404).json({ message: 'User not found' })
    const payload = { method, addedAt: new Date() }
    if (method === 'bkash') {
      if (!bkashNumber || !bkashNumber.trim()) return res.status(400).json({ message: 'bKash number required' })
      payload.bkashNumber = bkashNumber.trim()
      payload.nagadNumber = undefined
      payload.bankName = undefined
      payload.accountNumber = undefined
      payload.branch = undefined
    } else if (method === 'nagad') {
      if (!nagadNumber || !nagadNumber.trim()) return res.status(400).json({ message: 'Nagad number required' })
      payload.nagadNumber = nagadNumber.trim()
      payload.bkashNumber = undefined
      payload.bankName = undefined
      payload.accountNumber = undefined
      payload.branch = undefined
    } else if (method === 'bank') {
      if (!bankName || !accountNumber) return res.status(400).json({ message: 'Bank name and account number required' })
      payload.bankName = (bankName || '').trim()
      payload.accountNumber = (accountNumber || '').trim()
      payload.branch = branch ? branch.trim() : undefined
      payload.bkashNumber = undefined
      payload.nagadNumber = undefined
    }
    user.paymentMethod = payload
    user.paymentMethodLocked = true
    await user.save()
    const result = await User.findById(id).select('-password')
    return res.status(200).json({ message: 'Payment method updated', user: result })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Users list (admin only)
app.get('/api/users', auth, requireAdmin, async (req, res) => {
  try {
    const role = req.query.role
    const filter = role ? { role } : {}
    const users = await User.find(filter).select('-password').sort({ createdAt: -1 })
  const formatted = users.map(u => ({
    id: u._id,
    name: u.name,
    email: u.email,
    role: u.role,
    department: u.department || null,
    salary: u.salary || null,
    leave: u.leave || null,
    avatarUrl: u.avatarUrl || '',
    paymentMethod: u.paymentMethod || null,
    paymentMethodLocked: !!u.paymentMethodLocked,
  }))
    return res.json({ users: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Delete user (admin only)
app.delete('/api/users/:id', auth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params
    const deleted = await User.findByIdAndDelete(id)
    if (!deleted) return res.status(404).json({ message: 'User not found' })
    return res.json({ message: 'User deleted' })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Update user (admin only)
app.patch('/api/users/:id', auth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params
    const { name, email, role, department, salary, leave, password } = req.body
    const update = {}
    if (name) update.name = name
    if (email) update.email = email
    if (role && ['admin', 'user'].includes(role)) update.role = role
    if (department !== undefined) update.department = department
    if (salary !== undefined) update.salary = salary
    if (leave !== undefined) update.leave = leave
    if (password) {
      update.password = await bcrypt.hash(password, 10)
    }
    const updated = await User.findByIdAndUpdate(id, { $set: update }, { new: true })
    if (!updated) return res.status(404).json({ message: 'User not found' })
    return res.json({
      message: 'User updated',
      user: {
        id: updated._id,
        name: updated.name,
        email: updated.email,
        role: updated.role,
        department: updated.department || null,
        salary: updated.salary || null,
        leave: updated.leave || null,
        avatarUrl: updated.avatarUrl || '',
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Departments CRUD (admin only)
app.get('/api/departments', auth, requireAdmin, async (req, res) => {
  try {
    const items = await Department.find().sort({ name: 1 })
    return res.json({ departments: items })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

app.post('/api/departments', auth, requireAdmin, async (req, res) => {
  try {
    const { name, description } = req.body
    if (!name || !name.trim()) {
      return res.status(400).json({ message: 'Department name required' })
    }
    const exists = await Department.findOne({ name: name.trim() })
    if (exists) return res.status(409).json({ message: 'Department already exists' })
    const dep = await Department.create({ name: name.trim(), description: (description || '').trim() })
    return res.status(201).json({ message: 'Department created', department: dep })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

app.patch('/api/departments/:id', auth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params
    const { name, description } = req.body
    if (!name || !name.trim()) {
      return res.status(400).json({ message: 'Department name required' })
    }
    const updated = await Department.findByIdAndUpdate(
      id,
      { $set: { name: name.trim(), description: (description || '').trim() } },
      { new: true }
    )
    if (!updated) return res.status(404).json({ message: 'Department not found' })
    return res.json({ message: 'Department updated', department: updated })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

app.delete('/api/departments/:id', auth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params
    const del = await Department.findByIdAndDelete(id)
    if (!del) return res.status(404).json({ message: 'Department not found' })
    return res.json({ message: 'Department deleted' })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

const PORT = process.env.PORT || 5000
// On Vercel, export a serverless handler instead of listening
if (process.env.VERCEL) {
  const serverless = require('serverless-http')
  module.exports = serverless(app)
} else {
  app.listen(PORT, () => console.log(`Server running on port ${PORT}`))
}
// Department schema and model
const departmentSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, unique: true },
    description: { type: String, trim: true },
  },
  { timestamps: true }
)
const Department = mongoose.model('Department', departmentSchema)

// Payment schema and model
const paymentSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    email: { type: String, required: true, lowercase: true, trim: true },
    name: { type: String, required: true, trim: true },
    month: { type: String, required: true, trim: true }, // e.g., '2024-07'
    salary: { type: Number, required: true },
    allowance: { type: Number, default: 0 },
    deduction: { type: Number, default: 0 },
    status: { type: String, enum: ['Paid', 'Pending'], default: 'Pending' },
    payDate: { type: String, default: '' }, // keep as string to match UI input
  },
  { timestamps: true }
)
const Payment = mongoose.model('Payment', paymentSchema)

// Attendance schema and model
const attendanceSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    email: { type: String, required: true, lowercase: true, trim: true },
    name: { type: String, required: true, trim: true },
    date: { type: String, required: true, trim: true }, // YYYY-MM-DD
    arrivalTime: { type: String, default: '' }, // ISO time string
    status: { type: String, enum: ['OnTime', 'Late', 'Leave'], required: true },
    reason: { type: String, default: '' },
  },
  { timestamps: true }
)
attendanceSchema.index({ userId: 1, date: 1 }, { unique: true })
const Attendance = mongoose.model('Attendance', attendanceSchema)

// Attendance configuration (single doc)
const attendanceConfigSchema = new mongoose.Schema(
  {
    activeDate: { type: String, default: '' }, // YYYY-MM-DD when attendance started
    startTime: { type: String, default: '' }, // ISO timestamp for start
    graceMinutes: { type: Number, default: 0 }, // on-time window duration in minutes
    offDays: { type: [String], default: [] }, // list of YYYY-MM-DD strings
    dailyStartTime: { type: String, default: '' }, // 'HH:mm' 24h schedule for automatic daily start
    offDayReasons: { type: Object, default: {} }, // map of YYYY-MM-DD -> reason
  },
  { timestamps: true }
)
const AttendanceConfig = mongoose.model('AttendanceConfig', attendanceConfigSchema)

// Leave Request schema and model
const leaveRequestSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    email: { type: String, required: true, lowercase: true, trim: true },
    name: { type: String, required: true, trim: true },
    date: { type: String, required: true, trim: true }, // YYYY-MM-DD (single-day for now)
    type: { type: String, default: 'General' }, // e.g., Sick, Casual, etc.
    reason: { type: String, default: '' },
    status: { type: String, enum: ['Pending', 'Approved', 'Rejected'], default: 'Pending' },
  },
  { timestamps: true }
)
leaveRequestSchema.index({ userId: 1, date: 1 }, { unique: false })
const LeaveRequest = mongoose.model('LeaveRequest', leaveRequestSchema)

// Task schema and model
const taskSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    email: { type: String, required: true, lowercase: true, trim: true },
    name: { type: String, required: true, trim: true },
    title: { type: String, required: true, trim: true },
    description: { type: String, default: '' },
    status: { type: String, enum: ['Pending', 'Done'], default: 'Pending' },
    adminImageUrl: { type: String, default: '' },
    userImageUrl: { type: String, default: '' },
    userNote: { type: String, default: '' },
  },
  { timestamps: true }
)
const Task = mongoose.model('Task', taskSchema)

// Payments API (admin only)
app.post('/api/payments', auth, requireAdmin, async (req, res) => {
  try {
    const { userId, email, name, month, salary, allowance, deduction, status, payDate } = req.body
    if (!userId || !email || !name || !month || salary === undefined) {
      return res.status(400).json({ message: 'userId, email, name, month, and salary are required' })
    }
    const user = await User.findById(userId)
    if (!user) return res.status(404).json({ message: 'User not found' })
    const numericSalary = Number(salary)
    const numericAllowance = Number(allowance || 0)
    const numericDeduction = Number(deduction || 0)
    const normalizedStatus = status === 'Paid' ? 'Paid' : 'Pending'
    const payment = await Payment.create({
      userId: user._id,
      email,
      name,
      month,
      salary: numericSalary,
      allowance: numericAllowance,
      deduction: numericDeduction,
      status: normalizedStatus,
      payDate: normalizedStatus === 'Paid' ? (payDate || '') : '',
    })
    return res.status(201).json({
      message: 'Payment created',
      payment: {
        id: payment._id,
        userId: payment.userId,
        email: payment.email,
        name: payment.name,
        month: payment.month,
        salary: payment.salary,
        allowance: payment.allowance,
        deduction: payment.deduction,
        status: payment.status,
        payDate: payment.payDate,
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

app.get('/api/payments', auth, requireAdmin, async (req, res) => {
  try {
    const { month, status } = req.query
    const filter = {}
    if (month) filter.month = month
    if (status && ['Paid', 'Pending'].includes(status)) filter.status = status
    const items = await Payment.find(filter).sort({ createdAt: -1 })
    const formatted = items.map(p => ({
      id: p._id,
      userId: p.userId,
      email: p.email,
      name: p.name,
      month: p.month,
      salary: p.salary,
      allowance: p.allowance,
      deduction: p.deduction,
      status: p.status,
      payDate: p.payDate,
    }))
    return res.json({ payments: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Authenticated user payments history (non-admin)
app.get('/api/payments/me', auth, async (req, res) => {
  try {
    const { month, status } = req.query
    const filter = { userId: req.user.id }
    if (month) filter.month = month
    if (status && ['Paid', 'Pending'].includes(status)) filter.status = status
    const items = await Payment.find(filter).sort({ createdAt: -1 })
    const formatted = items.map(p => ({
      id: p._id,
      userId: p.userId,
      email: p.email,
      name: p.name,
      month: p.month,
      salary: p.salary,
      allowance: p.allowance,
      deduction: p.deduction,
      status: p.status,
      payDate: p.payDate,
    }))
    return res.json({ payments: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Create task (admin)
app.post('/api/tasks', auth, requireAdmin, async (req, res) => {
  try {
    const { userId, title, description, adminImageUrl } = req.body || {}
    if (!userId || !String(userId).trim()) {
      return res.status(400).json({ message: 'userId is required' })
    }
    if (!String(title || '').trim()) {
      return res.status(400).json({ message: 'title is required' })
    }
    const user = await User.findById(userId)
    if (!user) return res.status(404).json({ message: 'User not found' })
    const task = await Task.create({
      userId: user._id,
      email: user.email,
      name: user.name,
      title: String(title).trim(),
      description: String(description || '').trim(),
      status: 'Pending',
      adminImageUrl: String(adminImageUrl || ''),
    })
    return res.status(201).json({
      message: 'Task created',
      task: {
        id: task._id,
        userId: task.userId,
        email: task.email,
        name: task.name,
        title: task.title,
        description: task.description,
        status: task.status,
        adminImageUrl: task.adminImageUrl,
        userImageUrl: task.userImageUrl,
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// List tasks (admin)
app.get('/api/tasks', auth, requireAdmin, async (req, res) => {
  try {
    const { email, status } = req.query || {}
    const filter = {}
    if (email) filter.email = String(email).toLowerCase().trim()
    if (status && ['Pending', 'Done'].includes(status)) filter.status = status
    const items = await Task.find(filter).sort({ createdAt: -1 })
    const formatted = items.map(t => ({
      id: t._id,
      userId: t.userId,
      email: t.email,
      name: t.name,
      title: t.title,
      description: t.description,
      status: t.status,
      adminImageUrl: t.adminImageUrl,
      userImageUrl: t.userImageUrl,
      userNote: t.userNote || '',
      createdAt: t.createdAt,
    }))
    return res.json({ tasks: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// My tasks (user)
app.get('/api/tasks/me', auth, async (req, res) => {
  try {
    const items = await Task.find({ userId: req.user.id }).sort({ createdAt: -1 })
    const formatted = items.map(t => ({
      id: t._id,
      userId: t.userId,
      email: t.email,
      name: t.name,
      title: t.title,
      description: t.description,
      status: t.status,
      adminImageUrl: t.adminImageUrl,
      userImageUrl: t.userImageUrl,
      userNote: t.userNote || '',
      createdAt: t.createdAt,
    }))
    return res.json({ tasks: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Update task (user/admin)
app.patch('/api/tasks/:id', auth, async (req, res) => {
  try {
    const { id } = req.params
    const task = await Task.findById(id)
    if (!task) return res.status(404).json({ message: 'Task not found' })
    const isOwner = String(task.userId) === String(req.user.id)
    const isAdmin = req.user.role === 'admin'
    if (!isOwner && !isAdmin) return res.status(403).json({ message: 'Forbidden' })

    const { status, title, description, adminImageUrl, userImageUrl, userNote } = req.body || {}
    const update = {}
    if (isAdmin) {
      if (title !== undefined) update.title = String(title || '').trim()
      if (description !== undefined) update.description = String(description || '').trim()
      if (adminImageUrl !== undefined) update.adminImageUrl = String(adminImageUrl || '')
      if (status && ['Pending', 'Done'].includes(status)) update.status = status
    }
    if (isOwner) {
      if (userImageUrl !== undefined) update.userImageUrl = String(userImageUrl || '')
      if (userNote !== undefined) update.userNote = String(userNote || '').trim()
      if (status && ['Pending', 'Done'].includes(status)) update.status = status
    }
    const updated = await Task.findByIdAndUpdate(id, { $set: update }, { new: true })
    return res.json({
      message: 'Task updated',
      task: {
        id: updated._id,
        userId: updated.userId,
        email: updated.email,
        name: updated.name,
        title: updated.title,
        description: updated.description,
        status: updated.status,
        adminImageUrl: updated.adminImageUrl,
        userImageUrl: updated.userImageUrl,
        userNote: updated.userNote || '',
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Mark attendance (user)
app.post('/api/attendance/mark', auth, async (req, res) => {
  try {
    const { status, reason } = req.body || {}
    if (!['OnTime', 'Late'].includes(status)) {
      return res.status(400).json({ message: 'Invalid status' })
    }
    if (status === 'Late' && !String(reason || '').trim()) {
      return res.status(400).json({ message: 'Reason required for late attendance' })
    }
    const now = new Date()
    const date = now.toISOString().slice(0, 10) // YYYY-MM-DD
    const arrivalTime = now.toISOString()

    // Load config
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    // Off day check
    if (Array.isArray(config.offDays) && config.offDays.includes(date)) {
      return res.status(403).json({ message: 'Today is an off day. No attendance needed.' })
    }
    // Determine start: prefer manual start for today; otherwise use daily schedule
    let start
    if (config.activeDate === date && config.startTime) {
      start = new Date(config.startTime)
    } else if (config.dailyStartTime) {
      // Construct local time based on scheduled HH:mm for today's date
      const hhmm = String(config.dailyStartTime)
      if (!/^\d{2}:\d{2}$/.test(hhmm)) {
        return res.status(500).json({ message: 'Invalid daily start time configuration' })
      }
      start = new Date(`${date}T${hhmm}:00`)
    } else {
      return res.status(403).json({ message: 'Attendance not configured by admin.' })
    }
    if (now < start) {
      return res.status(403).json({ message: 'Attendance not started yet by admin.' })
    }
    const lateThreshold = start.getTime() + (Number(config.graceMinutes || 0) * 60000)
    if (status === 'OnTime' && now.getTime() > lateThreshold) {
      return res.status(400).json({ message: 'On-time window has closed.' })
    }
    if (status === 'Late' && now.getTime() <= lateThreshold) {
      return res.status(400).json({ message: 'Late attendance begins after the grace period.' })
    }
    // Block attendance marking if an approved leave exists for today
    const approvedLeave = await LeaveRequest.findOne({ userId: req.user.id, date, status: 'Approved' })
    if (approvedLeave) {
      return res.status(403).json({ message: 'Approved leave recorded for today. No attendance required.' })
    }
    const existing = await Attendance.findOne({ userId: req.user.id, date })
    if (existing) {
      return res.status(409).json({ message: 'Attendance already marked for today' })
    }
    const user = await User.findById(req.user.id).select('name email')
    const created = await Attendance.create({
      userId: req.user.id,
      email: user?.email || req.user.email,
      name: user?.name || 'Unknown',
      date,
      arrivalTime,
      status,
      reason: status === 'Late' ? String(reason || '').trim() : '',
    })
    return res.json({ attendance: created })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Mark leave (user)
app.post('/api/attendance/leave', auth, async (req, res) => {
  try {
    const { reason } = req.body || {}
    const now = new Date()
    const date = now.toISOString().slice(0, 10)

    // Load config and block on off day
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    if (Array.isArray(config.offDays) && config.offDays.includes(date)) {
      return res.status(403).json({ message: 'Today is an off day. No attendance needed.' })
    }
    // Block if an approved leave exists
    const approvedLeave = await LeaveRequest.findOne({ userId: req.user.id, date, status: 'Approved' })
    if (approvedLeave) {
      return res.status(403).json({ message: 'Approved leave already exists for today.' })
    }
    const existing = await Attendance.findOne({ userId: req.user.id, date })
    if (existing) {
      return res.status(409).json({ message: 'Attendance already marked for today' })
    }
    const user = await User.findById(req.user.id).select('name email')
    const created = await Attendance.create({
      userId: req.user.id,
      email: user?.email || req.user.email,
      name: user?.name || 'Unknown',
      date,
      arrivalTime: '',
      status: 'Leave',
      reason: String(reason || '').trim(),
    })
    return res.json({ attendance: created })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// User: create a leave request
app.post('/api/leave-requests', auth, async (req, res) => {
  try {
    const { date, type, reason } = req.body || {}
    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(String(date))) {
      return res.status(400).json({ message: 'Valid date YYYY-MM-DD required' })
    }
    const user = await User.findById(req.user.id).select('name email')
    const created = await LeaveRequest.create({
      userId: req.user.id,
      email: user?.email || req.user.email,
      name: user?.name || 'Unknown',
      date: String(date),
      type: String(type || 'General'),
      reason: String(reason || ''),
      status: 'Pending',
    })
    return res.json({ leaveRequest: created })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// User: list own leave requests
app.get('/api/leave-requests/me', auth, async (req, res) => {
  try {
    const { month } = req.query // optional YYYY-MM
    const filter = { userId: req.user.id }
    if (month && /^\d{4}-\d{2}$/.test(month)) {
      filter.date = { $regex: `^${month}` }
    }
    const items = await LeaveRequest.find(filter).sort({ date: -1, createdAt: -1 })
    return res.json({ leaveRequests: items })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Admin: list leave requests
app.get('/api/leave-requests', auth, requireAdmin, async (req, res) => {
  try {
    const { date, month, status } = req.query || {}
    const filter = {}
    if (date && /^\d{4}-\d{2}-\d{2}$/.test(String(date))) filter.date = String(date)
    else if (month && /^\d{4}-\d{2}$/.test(String(month))) filter.date = { $regex: `^${month}` }
    if (status && ['Pending', 'Approved', 'Rejected'].includes(String(status))) filter.status = String(status)
    const items = await LeaveRequest.find(filter).sort({ date: -1, createdAt: -1 })
    const formatted = items.map(l => ({
      id: l._id,
      userId: l.userId,
      email: l.email,
      name: l.name,
      date: l.date,
      type: l.type,
      reason: l.reason,
      status: l.status,
      createdAt: l.createdAt,
    }))
    return res.json({ leaveRequests: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Admin: approve or reject a leave request
app.patch('/api/leave-requests/:id', auth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params
    const { action } = req.body || {}
    if (!['approve', 'reject'].includes(String(action))) {
      return res.status(400).json({ message: 'action must be approve or reject' })
    }
    const reqDoc = await LeaveRequest.findById(id)
    if (!reqDoc) return res.status(404).json({ message: 'Leave request not found' })
    reqDoc.status = action === 'approve' ? 'Approved' : 'Rejected'
    await reqDoc.save()

    // On approve: create attendance record (Leave) if not already present
    let attendanceCreated = null
    let attendanceNote = ''
    if (reqDoc.status === 'Approved') {
      const existing = await Attendance.findOne({ userId: reqDoc.userId, date: reqDoc.date })
      if (existing) {
        attendanceNote = 'Attendance already exists for date; not overridden.'
      } else {
        attendanceCreated = await Attendance.create({
          userId: reqDoc.userId,
          email: reqDoc.email,
          name: reqDoc.name,
          date: reqDoc.date,
          arrivalTime: '',
          status: 'Leave',
          reason: reqDoc.reason || `${reqDoc.type} leave approved`,
        })
      }
    }

    return res.json({
      message: `Leave ${reqDoc.status.toLowerCase()}`,
      leaveRequest: reqDoc,
      attendanceCreated,
      attendanceNote,
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Get my attendance and summary
app.get('/api/attendance/me', auth, async (req, res) => {
  try {
    const { month } = req.query // YYYY-MM
    const filter = { userId: req.user.id }
    if (month && /^\d{4}-\d{2}$/.test(month)) {
      filter.date = { $regex: `^${month}` }
    }
    const items = await Attendance.find(filter).sort({ date: -1 })
    const summary = items.reduce((acc, a) => {
      if (a.status === 'Leave') acc.leave += 1
      else {
        acc.present += 1
        if (a.status === 'Late') acc.late += 1
      }
      return acc
    }, { present: 0, late: 0, leave: 0 })
    return res.json({ attendance: items, summary })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Admin attendance settings
app.get('/api/attendance/config', auth, async (req, res) => {
  try {
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    return res.json({
      config: {
        activeDate: config.activeDate || '',
        startTime: config.startTime || '',
        graceMinutes: Number(config.graceMinutes || 0),
        offDays: Array.isArray(config.offDays) ? config.offDays : [],
        dailyStartTime: config.dailyStartTime || '',
        offDayReasons: typeof config.offDayReasons === 'object' && config.offDayReasons ? config.offDayReasons : {},
      }
    })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Start attendance now (sets start time for today and grace minutes)
app.post('/api/attendance/config/start', auth, requireAdmin, async (req, res) => {
  try {
    const { graceMinutes } = req.body || {}
    const now = new Date()
    const today = now.toISOString().slice(0, 10)
    const isoNow = now.toISOString()
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    config.activeDate = today
    config.startTime = isoNow
    config.graceMinutes = Number.isFinite(Number(graceMinutes)) ? Number(graceMinutes) : Number(config.graceMinutes || 0)
    await config.save()
    return res.json({ message: 'Attendance started', config })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Update grace minutes only
app.patch('/api/attendance/config', auth, requireAdmin, async (req, res) => {
  try {
    const { graceMinutes } = req.body || {}
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    if (!Number.isFinite(Number(graceMinutes))) {
      return res.status(400).json({ message: 'graceMinutes must be a number' })
    }
    config.graceMinutes = Number(graceMinutes)
    await config.save()
    return res.json({ message: 'Grace minutes updated', config })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Set daily schedule (HH:mm and grace minutes)
app.patch('/api/attendance/config/schedule', auth, requireAdmin, async (req, res) => {
  try {
    const { dailyStartTime, graceMinutes } = req.body || {}
    if (!dailyStartTime || !/^\d{2}:\d{2}$/.test(String(dailyStartTime))) {
      return res.status(400).json({ message: 'dailyStartTime must be HH:mm (24h)' })
    }
    if (!Number.isFinite(Number(graceMinutes))) {
      return res.status(400).json({ message: 'graceMinutes must be a number' })
    }
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    config.dailyStartTime = String(dailyStartTime)
    config.graceMinutes = Number(graceMinutes)
    await config.save()
    return res.json({ message: 'Daily schedule updated', config })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Set active date override (attendance will honor daily schedule on this date)
app.post('/api/attendance/config/set-date', auth, requireAdmin, async (req, res) => {
  try {
    const { date } = req.body || {}
    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(String(date))) {
      return res.status(400).json({ message: 'Valid date YYYY-MM-DD required' })
    }
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    config.activeDate = String(date)
    // align startTime with daily schedule if present; else set to current time
    if (config.dailyStartTime && /^\d{2}:\d{2}$/.test(config.dailyStartTime)) {
      config.startTime = new Date(`${date}T${config.dailyStartTime}:00`).toISOString()
    } else {
      config.startTime = new Date().toISOString()
    }
    await config.save()
    return res.json({ message: 'Active date set', config })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Add an off day (YYYY-MM-DD)
app.post('/api/attendance/offdays', auth, requireAdmin, async (req, res) => {
  try {
    const { date, reason } = req.body || {}
    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return res.status(400).json({ message: 'Valid date YYYY-MM-DD required' })
    }
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    const set = new Set(Array.isArray(config.offDays) ? config.offDays : [])
    set.add(date)
    config.offDays = Array.from(set).sort()
    // store reason (optional)
    if (!config.offDayReasons || typeof config.offDayReasons !== 'object') config.offDayReasons = {}
    config.offDayReasons[date] = String(reason || '')
    await config.save()
    return res.json({ message: 'Off day added', offDays: config.offDays, offDayReasons: config.offDayReasons })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Remove an off day
app.delete('/api/attendance/offdays/:date', auth, requireAdmin, async (req, res) => {
  try {
    const { date } = req.params
    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return res.status(400).json({ message: 'Valid date YYYY-MM-DD required' })
    }
    const config = (await AttendanceConfig.findOne()) || await AttendanceConfig.create({})
    config.offDays = (Array.isArray(config.offDays) ? config.offDays : []).filter(d => d !== date)
    if (config.offDayReasons && typeof config.offDayReasons === 'object') {
      delete config.offDayReasons[date]
    }
    await config.save()
    return res.json({ message: 'Off day removed', offDays: config.offDays, offDayReasons: config.offDayReasons })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})

// Admin: list attendance records with optional filters
app.get('/api/attendance', auth, requireAdmin, async (req, res) => {
  try {
    const { date, month, status } = req.query
    const filter = {}
    if (date && /^\d{4}-\d{2}-\d{2}$/.test(date)) filter.date = date
    else if (month && /^\d{4}-\d{2}$/.test(month)) filter.date = { $regex: `^${month}` }
    if (status && ['OnTime', 'Late', 'Leave'].includes(status)) filter.status = status
    const items = await Attendance.find(filter).sort({ date: -1 })
    const formatted = items.map(a => ({
      id: a._id,
      userId: a.userId,
      email: a.email,
      name: a.name,
      date: a.date,
      time: a.arrivalTime ? new Date(a.arrivalTime).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '-',
      status: a.status,
      reason: a.reason || '',
    }))
    return res.json({ attendance: formatted })
  } catch (err) {
    return res.status(500).json({ message: 'Server error' })
  }
})