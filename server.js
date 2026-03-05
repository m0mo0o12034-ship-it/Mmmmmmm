const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// Supabase connection
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

// Middleware للتحقق من التوكن
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// Middleware للتحقق من الأدمن
const isAdmin = (req, res, next) => {
  if (req.user.email !== process.env.ADMIN_EMAIL) {
    return res.status(403).json({ error: 'Admin only' });
  }
  next();
};

// ------------------- Routes ------------------- //

// 1. تسجيل طالب جديد
app.post('/api/auth/register', async (req, res) => {
  try {
    const { fullName, email, password } = req.body;

    // التحقق من وجود المستخدم
    const { data: existingUser } = await supabase
      .from('students')
      .select('email')
      .eq('email', email)
      .single();

    if (existingUser) {
      return res.status(400).json({ error: 'Email already exists' });
    }

    // تشفير كلمة المرور
    const hashedPassword = await bcrypt.hash(password, 10);

    // حفظ المستخدم
    const { data, error } = await supabase
      .from('students')
      .insert([
        { full_name: fullName, email, password: hashedPassword }
      ])
      .select()
      .single();

    if (error) throw error;

    // إنشاء توكن
    const token = jwt.sign(
      { id: data.id, email: data.email, role: 'student' },
      process.env.JWT_SECRET
    );

    res.json({ token, user: { id: data.id, fullName: data.full_name, email: data.email } });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 2. تسجيل الدخول (طلاب + أدمن)
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // التحقق من الأدمن أولاً
    if (email === process.env.ADMIN_EMAIL) {
      if (password === process.env.ADMIN_PASSWORD) {
        const token = jwt.sign(
          { id: 'admin', email, role: 'admin' },
          process.env.JWT_SECRET
        );
        return res.json({ token, user: { email, role: 'admin' } });
      } else {
        return res.status(401).json({ error: 'Invalid admin credentials' });
      }
    }

    // البحث عن الطالب
    const { data: student, error } = await supabase
      .from('students')
      .select('*')
      .eq('email', email)
      .single();

    if (error || !student) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // التحقق من كلمة المرور
    const validPassword = await bcrypt.compare(password, student.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // إنشاء توكن
    const token = jwt.sign(
      { id: student.id, email: student.email, role: 'student' },
      process.env.JWT_SECRET
    );

    res.json({ 
      token, 
      user: { 
        id: student.id, 
        fullName: student.full_name, 
        email: student.email, 
        role: 'student' 
      } 
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 3. الحصول على جميع الطلاب (للأدمن فقط)
app.get('/api/admin/students', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('students')
      .select('*')
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 4. حذف طالب (للأدمن فقط)
app.delete('/api/admin/students/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { error } = await supabase
      .from('students')
      .delete()
      .eq('id', req.params.id);

    if (error) throw error;
    res.json({ message: 'Student deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 5. إضافة ملف (للأدمن فقط)
app.post('/api/admin/files', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { title, file_url, file_type, year, category, form_url } = req.body;
    
    const { data, error } = await supabase
      .from('files')
      .insert([
        { title, file_url, file_type, year, category, form_url }
      ])
      .select();

    if (error) throw error;
    res.json(data[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 6. حذف ملف (للأدمن فقط)
app.delete('/api/admin/files/:id', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { error } = await supabase
      .from('files')
      .delete()
      .eq('id', req.params.id);

    if (error) throw error;
    res.json({ message: 'File deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 7. الحصول على الملفات (حسب النوع والسنة)
app.get('/api/files', authenticateToken, async (req, res) => {
  try {
    const { type, year } = req.query;
    let query = supabase.from('files').select('*');

    if (type) query = query.eq('file_type', type);
    if (year) query = query.eq('year', year);

    const { data, error } = await query.order('created_at', { ascending: false });

    if (error) throw error;
    res.json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 8. تحديث رابط Google Form
app.put('/api/admin/exam-link', authenticateToken, isAdmin, async (req, res) => {
  try {
    const { form_url } = req.body;
    
    const { data, error } = await supabase
      .from('files')
      .update({ form_url, updated_at: new Date() })
      .eq('file_type', 'google_form')
      .select();

    if (error) throw error;
    res.json(data[0]);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});