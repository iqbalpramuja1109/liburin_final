const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const nodemailer = require('nodemailer');

const app = express();
const port = 3000;

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(__dirname));

// Konfigurasi Koneksi PostgreSQL (Navicat)
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

// Konfigurasi Pengirim Email OTP (Gmail App Password)
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: 'liburinofficialreal@gmail.com',        // Ganti dengan email Gmail pengirim OTP
        pass: 'bdcz qnmd elgj uisi'        // Ganti dengan 16 digit App Password Google
    }
});

const otpStore = {};
let autoApproveSetting = false; // Default: Manual (false)

// ENDPOINT MODE PERSETUJUAN MANUAL / OTOMATIS
app.get('/api/settings/auto-approve', (req, res) => {
    res.json({ autoApprove: autoApproveSetting });
});

app.post('/api/settings/auto-approve', (req, res) => {
    autoApproveSetting = Boolean(req.body.autoApprove);
    res.json({ autoApprove: autoApproveSetting });
});

// ENDPOINT KIRIM OTP EMAIL
app.post('/api/send-otp', async (req, res) => {
    const { email, role, purpose } = req.body;
    if (!email) return res.status(400).json({ error: 'Alamat email wajib diisi!' });

    try {
        if (purpose === 'register' || purpose === 'change_email') {
            const checkExist = await pool.query('SELECT id_user FROM users WHERE email = $1', [email]);
            if (checkExist.rows.length > 0) {
                return res.status(400).json({ error: 'Email tersebut sudah terdaftar di sistem!' });
            }
        } else if (purpose === 'reset' || purpose === 'change_password') {
            const checkUser = await pool.query('SELECT id_user, role FROM users WHERE email = $1', [email]);
            if (checkUser.rows.length === 0) {
                return res.status(404).json({ error: 'Email tidak ditemukan di database!' });
            }
            if (role && checkUser.rows[0].role !== role) {
                return res.status(403).json({ error: 'Role akun tidak sesuai untuk halaman ini!' });
            }
        }

        const otpCode = Math.floor(100000 + Math.random() * 900000).toString();
        otpStore[email] = {
            code: otpCode,
            expiresAt: Date.now() + 5 * 60 * 1000
        };

        // Timeout 3 detik agar tidak menggantung jika SMTP diblokir cloud
        await Promise.race([
            transporter.sendMail({
                from: '"Libur.in Indonesia" <noreply@liburin.com>',
                to: email,
                subject: `Kode Verifikasi OTP Libur.in: ${otpCode}`,
                html: `
                    <div style="font-family: Arial, sans-serif; padding: 20px; border: 1px solid #e2e8f0; border-radius: 12px; max-width: 450px;">
                        <h2 style="color: #2563eb; margin-top: 0;">Kode Verifikasi Libur.in</h2>
                        <p style="color: #475569; font-size: 14px;">Gunakan kode OTP 6 digit di bawah ini untuk verifikasi akun Anda:</p>
                        <div style="background: #f1f5f9; padding: 15px; text-align: center; font-size: 28px; font-weight: bold; letter-spacing: 6px; color: #0f172a; border-radius: 8px; margin: 16px 0;">
                            ${otpCode}
                        </div>
                        <p style="color: #94a3b8; font-size: 12px;">Berlaku selama 5 menit.</p>
                    </div>
                `
            }),
            new Promise((_, reject) => setTimeout(() => reject(new Error('SMTP_TIMEOUT')), 3000))
        ]);

        res.json({ message: 'Kode OTP berhasil dikirim ke email!' });
    } catch (emailErr) {
        console.log('SMTP diblokir cloud, menampilkan OTP fallback:', emailErr.message);
        const fallbackCode = otpStore[email] ? otpStore[email].code : '';
        if (fallbackCode) {
            return res.json({
                success: true,
                message: `Mode Demo: Kode OTP Anda adalah ${fallbackCode}`
            });
        }
        res.status(500).json({ error: 'Terjadi kesalahan pada server.' });
    }
});
function verifyOtp(email, inputOtp) {
    const record = otpStore[email];
    if (!record) return { valid: false, msg: 'Kode OTP belum dikirim atau sudah kadaluarsa. Klik Kirim OTP!' };
    if (Date.now() > record.expiresAt) {
        delete otpStore[email];
        return { valid: false, msg: 'Kode OTP sudah kadaluarsa. Silakan kirim ulang!' };
    }
    if (record.code !== String(inputOtp).trim()) {
        return { valid: false, msg: 'Kode OTP yang Anda masukkan salah!' };
    }
    delete otpStore[email];
    return { valid: true };
}
// REGISTER USER & ADMIN
app.post('/api/register', async (req, res) => {
    const { nama_lengkap, email, no_hp, password, otp } = req.body;
    const check = verifyOtp(email, otp);
    if (!check.valid) return res.status(400).json({ error: check.msg });

    try {
        const result = await pool.query(
            `INSERT INTO users (nama_lengkap, email, no_hp, password, role) 
             VALUES ($1, $2, $3, $4, 'user') RETURNING id_user, nama_lengkap, email, no_hp, role`,
            [nama_lengkap, email, no_hp, password]
        );
        res.json({ message: 'Registrasi berhasil!', user: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/register-admin', async (req, res) => {
    const { nama_lengkap, email, no_hp, password, otp } = req.body;
    const check = verifyOtp(email, otp);
    if (!check.valid) return res.status(400).json({ error: check.msg });

    try {
        const result = await pool.query(
            `INSERT INTO users (nama_lengkap, email, no_hp, password, role) 
             VALUES ($1, $2, $3, $4, 'admin') RETURNING id_user, nama_lengkap, email, no_hp, role`,
            [nama_lengkap, email, no_hp, password]
        );
        res.json({ message: 'Akun Admin berhasil dibuat!', user: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// LOGIN & RESET PASSWORD
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const result = await pool.query(
            'SELECT id_user, nama_lengkap, email, no_hp, role FROM users WHERE email = $1 AND password = $2',
            [email, password]
        );
        if (result.rows.length === 0) return res.status(401).json({ error: 'Email atau kata sandi salah!' });
        res.json({ message: 'Login berhasil!', user: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/reset-password', async (req, res) => {
    const { email, otp, new_password } = req.body;
    const check = verifyOtp(email, otp);
    if (!check.valid) return res.status(400).json({ error: check.msg });

    try {
        const result = await pool.query(
            'UPDATE users SET password = $1 WHERE email = $2 RETURNING id_user',
            [new_password, email]
        );
        if (result.rows.length === 0) return res.status(404).json({ error: 'Akun tidak ditemukan!' });
        res.json({ message: 'Kata sandi berhasil diperbarui! Silakan masuk dengan sandi baru.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// UPDATE PROFIL USER / ADMIN
app.put('/api/user/:id', async (req, res) => {
    const { id } = req.params;
    const { nama_lengkap, email, no_hp, password, otp_email, otp_password } = req.body;

    try {
        const current = await pool.query('SELECT * FROM users WHERE id_user = $1', [id]);
        if (current.rows.length === 0) return res.status(404).json({ error: 'User tidak ditemukan' });
        const userRow = current.rows[0];

        if (email && email !== userRow.email) {
            const checkEmail = verifyOtp(email, otp_email);
            if (!checkEmail.valid) return res.status(400).json({ error: checkEmail.msg });
        }

        let finalPassword = userRow.password;
        if (password) {
            const checkPass = verifyOtp(userRow.email, otp_password);
            if (!checkPass.valid) return res.status(400).json({ error: checkPass.msg });
            finalPassword = password;
        }

        const updated = await pool.query(
            `UPDATE users SET nama_lengkap = $1, email = $2, no_hp = $3, password = $4 
             WHERE id_user = $5 RETURNING id_user, nama_lengkap, email, no_hp, role`,
            [nama_lengkap, email, no_hp, finalPassword, id]
        );
        res.json({ message: 'Profil diperbarui', data: updated.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// CRUD DESTINASI
app.get('/api/destinasi', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM destinasi ORDER BY id_destinasi ASC');
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/destinasi', async (req, res) => {
    const { nama_wisata, kategori, lokasi, harga_tiket, deskripsi, gambar_url } = req.body;
    try {
        const result = await pool.query(
            `INSERT INTO destinasi (nama_wisata, kategori, lokasi, harga_tiket, deskripsi, gambar_url) 
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [nama_wisata, kategori, lokasi, harga_tiket, deskripsi, gambar_url]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/api/destinasi/:id', async (req, res) => {
    const { id } = req.params;
    const { nama_wisata, kategori, lokasi, harga_tiket, deskripsi, gambar_url } = req.body;
    try {
        const result = await pool.query(
            `UPDATE destinasi SET nama_wisata=$1, kategori=$2, lokasi=$3, harga_tiket=$4, deskripsi=$5, gambar_url=$6 
             WHERE id_destinasi=$7 RETURNING *`,
            [nama_wisata, kategori, lokasi, harga_tiket, deskripsi, gambar_url, id]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/destinasi/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM destinasi WHERE id_destinasi = $1', [req.params.id]);
        res.json({ message: 'Destinasi dihapus' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// TRANSAKSI & VERIFIKASI (MENDUKUNG MODE OTOMATIS & MANUAL)
app.get('/api/transaksi', async (req, res) => {
    const { userId } = req.query;
    try {
        let query = `
            SELECT t.*, d.nama_wisata, d.lokasi, u.nama_lengkap 
            FROM transaksi t
            JOIN destinasi d ON t.id_destinasi = d.id_destinasi
            LEFT JOIN users u ON t.id_user = u.id_user
        `;
        const params = [];
        if (userId) {
            query += ' WHERE t.id_user = $1';
            params.push(userId);
        }
        query += ' ORDER BY t.id_transaksi DESC';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/transaksi', async (req, res) => {
    const { kode_booking, id_user, id_destinasi, tanggal_kunjungan, jumlah_tiket, total_bayar, metode_pembayaran } = req.body;
    const initialStatus = autoApproveSetting ? 'Diterima' : 'Menunggu Persetujuan';
    try {
        const result = await pool.query(
            `INSERT INTO transaksi (kode_booking, id_user, id_destinasi, tanggal_kunjungan, jumlah_tiket, total_bayar, metode_pembayaran, status_pembayaran)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
            [kode_booking, id_user, id_destinasi, tanggal_kunjungan, jumlah_tiket, total_bayar, metode_pembayaran, initialStatus]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/api/transaksi/:kode/status', async (req, res) => {
    const { kode } = req.params;
    const { status } = req.body;
    try {
        const result = await pool.query(
            'UPDATE transaksi SET status_pembayaran = $1 WHERE kode_booking = $2 RETURNING *',
            [status, kode]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// LIVE CHAT & DAFTAR INBOX ADMIN
app.get('/api/admin/chats', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                p.id_user,
                u.nama_lengkap,
                MAX(p.kode_booking) AS kode_booking,
                (SELECT isi_pesan FROM pesan_cs WHERE id_user = p.id_user ORDER BY created_at DESC LIMIT 1) AS last_message,
                COUNT(*) FILTER (WHERE p.pengirim = 'user' AND p.dibaca_admin = FALSE) AS unread_count,
                MAX(p.created_at) AS last_time
            FROM pesan_cs p
            LEFT JOIN users u ON p.id_user = u.id_user
            GROUP BY p.id_user, u.nama_lengkap
            ORDER BY last_time DESC
        `);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/chat/:userId', async (req, res) => {
    const { userId } = req.params;
    const { reader } = req.query;
    try {
        if (reader === 'user') {
            await pool.query("UPDATE pesan_cs SET dibaca_user = TRUE WHERE id_user = $1 AND pengirim = 'admin'", [userId]);
        } else if (reader === 'admin') {
            await pool.query("UPDATE pesan_cs SET dibaca_admin = TRUE WHERE id_user = $1 AND pengirim = 'user'", [userId]);
        }
        const result = await pool.query('SELECT * FROM pesan_cs WHERE id_user = $1 ORDER BY created_at ASC', [userId]);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/chat', async (req, res) => {
    const { id_user, pengirim, kode_booking, isi_pesan } = req.body;
    try {
        const dibaca_user = pengirim === 'user';
        const dibaca_admin = pengirim === 'admin';
        const result = await pool.query(
            `INSERT INTO pesan_cs (id_user, pengirim, kode_booking, isi_pesan, dibaca_user, dibaca_admin)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [id_user, pengirim, kode_booking, isi_pesan, dibaca_user, dibaca_admin]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server Libur.in berjalan di port ${PORT}`);
});
