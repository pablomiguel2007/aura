const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const shortid = require('shortid');
const { Low, JSONFile } = require('lowdb');

const app = express();
app.use(cors());
app.use(bodyParser.json());

const SECRET = process.env.JWT_SECRET || 'aura_dev_secret';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';

// lowdb setup
const dbFile = path.join(__dirname, 'db.json');
const adapter = new JSONFile(dbFile);
const db = new Low(adapter);
async function initDB(){
  await db.read();
  db.data = db.data || { users: [], products: [], orders: [] };
  await db.write();
}
initDB();

function createToken(payload){ return jwt.sign(payload, SECRET, { expiresIn: '7d' }); }
function authMiddleware(req,res,next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({message:'No token'});
  const parts = auth.split(' ');
  if(parts.length !== 2) return res.status(401).json({message:'Invalid token'});
  const token = parts[1];
  try{
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  }catch(e){ return res.status(401).json({message:'Token inválido'}); }
}

// public: list products
app.get('/api/products', async (req,res)=>{
  await db.read();
  res.json(db.data.products);
});

// admin quick login
app.post('/api/admin/login', (req,res)=>{
  const { password } = req.body;
  if(password === ADMIN_PASSWORD){
    const token = createToken({ id: 'admin', role: 'admin' });
    return res.json({ token });
  }
  res.status(401).json({ message: 'Senha inválida' });
});

// create product (admin)
app.post('/api/products', authMiddleware, async (req,res)=>{
  if(req.user.role !== 'admin') return res.status(403).json({message:'Acesso negado'});
  const p = req.body;
  p.id = shortid.generate();
  await db.read();
  db.data.products.push(p);
  await db.write();
  res.json(p);
});

// edit product
app.put('/api/products/:id', authMiddleware, async (req,res)=>{
  if(req.user.role !== 'admin') return res.status(403).json({message:'Acesso negado'});
  const id = req.params.id;
  await db.read();
  const idx = db.data.products.findIndex(x=>x.id===id);
  if(idx===-1) return res.status(404).json({message:'Produto não encontrado'});
  db.data.products[idx] = { ...db.data.products[idx], ...req.body };
  await db.write();
  res.json(db.data.products[idx]);
});

// delete product
app.delete('/api/products/:id', authMiddleware, async (req,res)=>{
  if(req.user.role !== 'admin') return res.status(403).json({message:'Acesso negado'});
  const id = req.params.id;
  await db.read();
  db.data.products = db.data.products.filter(x=>x.id!==id);
  await db.write();
  res.json({ success:true });
});

// orders
app.post('/api/orders', authMiddleware, async (req,res)=>{
  const { cart, total, address } = req.body;
  if(!cart || !Array.isArray(cart)) return res.status(400).json({message:'Carrinho inválido'});
  await db.read();
  const order = { id: shortid.generate(), userId: req.user.id || 'guest', cart, total, address, status: 'pending', createdAt: Date.now() };
  db.data.orders.push(order);
  await db.write();
  res.json(order);
});

// serve static dist for quick local testing if needed
app.use('/', express.static(path.join(__dirname, '..', 'dist')));

// start
const PORT = process.env.PORT || 4000;
app.listen(PORT, ()=> console.log('Aura Store backend rodando na porta', PORT));
