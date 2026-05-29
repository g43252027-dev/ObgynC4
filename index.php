<?php
// ================================================================
//  KONFIGURASI DATABASE — Sesuaikan dengan server Anda
// ================================================================
// ================================================================
//  KONFIGURASI — Sesuaikan sebelum dijalankan
//  Lalu import obgyn_db.sql ke phpMyAdmin / MySQL
// ================================================================
define('DB_HOST', 'localhost');   // Host MySQL
define('DB_USER', 'root');        // Username MySQL
define('DB_PASS', '');            // Password MySQL
define('DB_NAME', 'obgyn_db');    // Nama database
define('DB_PORT', 3306);          // Port (default 3306)

session_start();

// ── Koneksi DB ──────────────────────────────────────────────────
function db() {
    static $conn = null;
    if ($conn === null) {
        $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT);
        if ($conn->connect_error) {
            $isDev = in_array(DB_HOST, ['localhost','127.0.0.1']);
            $msg = $isDev
                ? 'Koneksi DB gagal: '.$conn->connect_error.' — Pastikan XAMPP/Laragon aktif dan database sudah diimport.'
                : 'Layanan sementara tidak tersedia.';
            // Jika ini request AJAX, balas JSON; jika halaman biasa, tampilkan pesan
            if (!empty($_SERVER['HTTP_X_REQUESTED_WITH']) || !empty($_POST['action']) || !empty($_GET['action'])) {
                echo json_encode(['success'=>false,'message'=>$msg]); exit;
            }
            die('<div style="font-family:sans-serif;padding:40px;text-align:center;"><h2 style="color:#c0392b">&#9888; Koneksi Database Gagal</h2><p>'.$msg.'</p><p style="color:#888;font-size:0.9em">Buka <code>index.php</code> dan sesuaikan <code>DB_USER</code> / <code>DB_PASS</code>, lalu import <code>obgyn_db.sql</code>.</p></div>');
        }
        $conn->set_charset('utf8mb4');
    }
    return $conn;
}

// ── Helpers ──────────────────────────────────────────────────────
function jres($data, $code=200){ http_response_code($code); header('Content-Type:application/json'); echo json_encode($data); exit; }
function sc($v){ return htmlspecialchars(strip_tags(trim($v))); }
function uid(){ return $_SESSION['uid'] ?? null; }
function role(){ return $_SESSION['role'] ?? 'user'; }
function isLoggedIn(){ return !empty($_SESSION['uid']); }

// ================================================================
//  HANDLE API — jika ada POST/GET action, proses & keluar
// ================================================================
$action = $_POST['action'] ?? $_GET['action'] ?? '';
if ($action) {
    header('Content-Type: application/json');

    switch ($action) {

    // ── REGISTER ────────────────────────────────────────────────
    case 'register':
        $nama    = sc($_POST['nama']    ?? '');
        $email   = strtolower(sc($_POST['email']   ?? ''));
        $pass    = $_POST['password']  ?? '';
        $confirm = $_POST['confirm']   ?? '';
        $tel     = sc($_POST['telepon'] ?? '');
        $alamat  = sc($_POST['alamat']  ?? '');
        $usia    = sc($_POST['usia']    ?? '');
        $tgl     = sc($_POST['tanggal_lahir'] ?? '');
        $jk      = sc($_POST['jenis_kelamin'] ?? '');

        if (!$nama)  jres(['success'=>false,'message'=>'Nama wajib diisi.']);
        if (!$email) jres(['success'=>false,'message'=>'Email wajib diisi.']);
        if (!filter_var($email,FILTER_VALIDATE_EMAIL)) jres(['success'=>false,'message'=>'Format email tidak valid.']);
        if (strlen($pass)<6) jres(['success'=>false,'message'=>'Password minimal 6 karakter.']);
        if ($pass!==$confirm) jres(['success'=>false,'message'=>'Konfirmasi password tidak cocok.']);

        $c=$c=db();
        $st=$c->prepare("SELECT id FROM users WHERE email=?");
        $st->bind_param('s',$email); $st->execute();
        if($st->get_result()->num_rows>0) jres(['success'=>false,'message'=>'Email sudah terdaftar.']);
        $st->close();

        $hash=password_hash($pass,PASSWORD_DEFAULT);
        $tgl_val = $tgl ?: null;
        $st=$c->prepare("INSERT INTO users(nama,email,password,telepon,alamat,usia,tanggal_lahir,jenis_kelamin) VALUES(?,?,?,?,?,?,?,?)");
        $st->bind_param('ssssssss',$nama,$email,$hash,$tel,$alamat,$usia,$tgl_val,$jk);
        $ok=$st->execute();
        jres($ok ? ['success'=>true,'message'=>'Registrasi berhasil! Silakan login.']
        : ['success'=>false,'message'=>'Gagal menyimpan: '.$c->error]);

    // ── LOGIN ────────────────────────────────────────────────────
    case 'login':
        $email = strtolower(sc($_POST['email'] ?? ''));
        $pass  = $_POST['password'] ?? '';
        if(!$email||!$pass) jres(['success'=>false,'message'=>'Email dan password wajib diisi.']);

        $c=db();
        $st=$c->prepare("SELECT id,nama,email,password,role FROM users WHERE email=?");
        $st->bind_param('s',$email); $st->execute();
        $u=$st->get_result()->fetch_assoc(); $st->close();

        if($u && password_verify($pass,$u['password'])){
            $_SESSION['uid']   = $u['id'];
            $_SESSION['email'] = $u['email'];
            $_SESSION['nama']  = $u['nama'];
            $_SESSION['role']  = $u['role'];
            // Log
            $ip=substr($_SERVER['REMOTE_ADDR']??'',0,50);
            $ua=substr($_SERVER['HTTP_USER_AGENT']??'',0,255);
            $st=$c->prepare("INSERT INTO login_logs(user_id,email,nama,aksi,ip_address,user_agent) VALUES(?,?,?,'login',?,?)");
            $st->bind_param('issss',$u['id'],$u['email'],$u['nama'],$ip,$ua); $st->execute(); $st->close();
            jres(['success'=>true,'nama'=>$u['nama'],'email'=>$u['email'],'role'=>$u['role']]);
        }
        jres(['success'=>false,'message'=>'Email atau password salah.']);

    // ── LOGOUT ──────────────────────────────────────────────────
    case 'logout':
        if(uid()){
            $c=db(); $uid=uid(); $em=$_SESSION['email']; $nm=$_SESSION['nama'];
            $ip=substr($_SERVER['REMOTE_ADDR']??'',0,50);
            $ua=substr($_SERVER['HTTP_USER_AGENT']??'',0,255);
            $st=$c->prepare("INSERT INTO login_logs(user_id,email,nama,aksi,ip_address,user_agent) VALUES(?,?,?,'logout',?,?)");
            $st->bind_param('issss',$uid,$em,$nm,$ip,$ua); $st->execute(); $st->close();
        }
        session_destroy();
        jres(['success'=>true]);

    // ── CEK SESI ────────────────────────────────────────────────
    case 'check':
        if(uid()) jres(['loggedIn'=>true,'nama'=>$_SESSION['nama'],'email'=>$_SESSION['email'],'role'=>$_SESSION['role']]);
        else jres(['loggedIn'=>false]);

    // ── RESERVASI: TAMBAH ────────────────────────────────────────
    case 'reservasi_tambah':
        if(!uid()) jres(['success'=>false,'message'=>'Silakan login dahulu.'],401);
        $nama   =sc($_POST['nama']    ?? '');
        $tgl    =sc($_POST['tanggal'] ?? '');
        $poli   =sc($_POST['poli']    ?? '');
        $dokter =sc($_POST['dokter']  ?? '');
        $keluhan=sc($_POST['keluhan'] ?? '');
        $uid_v  =uid();
        if(!$nama) jres(['success'=>false,'message'=>'Nama wajib diisi.']);
        if(!$tgl)  jres(['success'=>false,'message'=>'Tanggal wajib diisi.']);
        $c=db();
        $st=$c->prepare("INSERT INTO reservasi(user_id,nama,tanggal,poli,dokter,keluhan) VALUES(?,?,?,?,?,?)");
        $st->bind_param('isssss',$uid_v,$nama,$tgl,$poli,$dokter,$keluhan);
        $ok=$st->execute();
        jres($ok ? ['success'=>true,'message'=>'Reservasi berhasil!','id'=>$c->insert_id]
        : ['success'=>false,'message'=>'Gagal: '.$c->error]);

    // ── RESERVASI: LIST ──────────────────────────────────────────
    case 'reservasi_list':
        if(!uid()) jres(['success'=>false,'message'=>'Login dahulu.'],401);
        $c=db();
        if(role()==='admin'){
            $r=$c->query("SELECT r.*,u.email AS user_email FROM reservasi r LEFT JOIN users u ON r.user_id=u.id ORDER BY r.created_at DESC");
        } else {
            $uid_v=uid();
            $st=$c->prepare("SELECT * FROM reservasi WHERE user_id=? ORDER BY created_at DESC");
            $st->bind_param('i',$uid_v); $st->execute(); $r=$st->get_result();
        }
        $data=[];
        while($row=$r->fetch_assoc()) $data[]=$row;
        jres(['success'=>true,'data'=>$data]);

    // ── RESERVASI: HAPUS ─────────────────────────────────────────
    case 'reservasi_hapus':
        if(!uid()) jres(['success'=>false,'message'=>'Login dahulu.'],401);
        $id=(int)($_POST['id']??0);
        if(!$id) jres(['success'=>false,'message'=>'ID tidak valid.']);
        $c=db();
        if(role()==='admin'){
            $st=$c->prepare("DELETE FROM reservasi WHERE id=?"); $st->bind_param('i',$id);
        } else {
            $uid_v=uid();
            $st=$c->prepare("DELETE FROM reservasi WHERE id=? AND user_id=?"); $st->bind_param('ii',$id,$uid_v);
        }
        $st->execute();
        jres($st->affected_rows>0 ? ['success'=>true] : ['success'=>false,'message'=>'Data tidak ditemukan.']);

    // ── RESERVASI: HAPUS SEMUA (admin) ───────────────────────────
    case 'reservasi_hapus_semua':
        if(role()!=='admin') jres(['success'=>false,'message'=>'Akses ditolak.'],403);
        db()->query("DELETE FROM reservasi");
        jres(['success'=>true]);

    // ── RESERVASI: UPDATE STATUS (admin) ────────────────────────
    case 'reservasi_status':
        if(role()!=='admin') jres(['success'=>false,'message'=>'Akses ditolak.'],403);
        $id     = (int)($_POST['id'] ?? 0);
        $status = sc($_POST['status'] ?? '');
        $allowed = ['pending','konfirmasi','selesai','batal'];
        if(!$id || !in_array($status,$allowed)) jres(['success'=>false,'message'=>'Data tidak valid.']);
        $c=db();
        $st=$c->prepare("UPDATE reservasi SET status=? WHERE id=?");
        $st->bind_param('si',$status,$id);
        $st->execute();
        jres($st->affected_rows>0 ? ['success'=>true] : ['success'=>false,'message'=>'Data tidak ditemukan.']);

    // ── RESERVASI: EDIT (user: hanya pending miliknya; admin: semua) ──────────────
    case 'reservasi_edit':
        if(!uid()) jres(['success'=>false,'message'=>'Login dahulu.'],401);
        $id     =(int)($_POST['id']      ?? 0);
        $nama   =sc($_POST['nama']       ?? '');
        $tgl    =sc($_POST['tanggal']    ?? '');
        $poli   =sc($_POST['poli']       ?? '');
        $dokter =sc($_POST['dokter']     ?? '');
        $keluhan=sc($_POST['keluhan']    ?? '');
        $status_edit = sc($_POST['status_edit'] ?? '');
        $uid_v  =uid();
        if(!$id)   jres(['success'=>false,'message'=>'ID tidak valid.']);
        if(!$nama) jres(['success'=>false,'message'=>'Nama wajib diisi.']);
        if(!$tgl)  jres(['success'=>false,'message'=>'Tanggal wajib diisi.']);
        $c=db();
        if(role()==='admin'){
            // Admin: cek data ada saja, boleh edit semua status
            $ck=$c->prepare("SELECT id,status FROM reservasi WHERE id=?");
            $ck->bind_param('i',$id); $ck->execute();
            $row=$ck->get_result()->fetch_assoc(); $ck->close();
            if(!$row) jres(['success'=>false,'message'=>'Data tidak ditemukan.']);
            $allowed_status=['pending','konfirmasi','selesai','batal'];
            $new_status=in_array($status_edit,$allowed_status) ? $status_edit : $row['status'];
            $st=$c->prepare("UPDATE reservasi SET nama=?,tanggal=?,poli=?,dokter=?,keluhan=?,status=? WHERE id=?");
            $st->bind_param('ssssssi',$nama,$tgl,$poli,$dokter,$keluhan,$new_status,$id);
        } else {
            // User biasa: cek kepemilikan & status masih pending
            $ck=$c->prepare("SELECT id,status FROM reservasi WHERE id=? AND user_id=?");
            $ck->bind_param('ii',$id,$uid_v); $ck->execute();
            $row=$ck->get_result()->fetch_assoc(); $ck->close();
            if(!$row) jres(['success'=>false,'message'=>'Data tidak ditemukan.']);
            if($row['status']!=='pending') jres(['success'=>false,'message'=>'Hanya pendaftaran berstatus Pending yang bisa diedit.']);
            $st=$c->prepare("UPDATE reservasi SET nama=?,tanggal=?,poli=?,dokter=?,keluhan=? WHERE id=? AND user_id=?");
            $st->bind_param('sssssii',$nama,$tgl,$poli,$dokter,$keluhan,$id,$uid_v);
        }
        $st->execute();
        jres($st->affected_rows>=0 ? ['success'=>true,'message'=>'Data berhasil diperbarui.']
        : ['success'=>false,'message'=>'Gagal: '.$c->error]);

    // ── RESERVASI: RIWAYAT USER ──────────────────────────────────
    case 'reservasi_saya':
        if(!uid()) jres(['success'=>false,'message'=>'Login dahulu.'],401);
        $uid_v=uid();
        $c=db();
        $st=$c->prepare("SELECT * FROM reservasi WHERE user_id=? ORDER BY created_at DESC");
        $st->bind_param('i',$uid_v); $st->execute();
        $r=$st->get_result();
        $data=[]; while($row=$r->fetch_assoc()) $data[]=$row;
        jres(['success'=>true,'data'=>$data]);

    // ── USER LIST (admin) ────────────────────────────────────────
    case 'user_list':
        if(role()!=='admin') jres(['success'=>false,'message'=>'Akses ditolak.'],403);
        $r=db()->query("SELECT id,nama,email,telepon,usia,jenis_kelamin,alamat,tanggal_lahir,role,created_at FROM users ORDER BY created_at DESC");
        $data=[]; while($row=$r->fetch_assoc()) $data[]=$row;
        jres(['success'=>true,'data'=>$data]);

    // ── UPDATE ROLE USER (admin) ─────────────────────────────────
    case 'user_update_role':
        if(role()!=='admin') jres(['success'=>false,'message'=>'Akses ditolak.'],403);
        $id=(int)($_POST['id']??0);
        $new_role=sc($_POST['role']??'');
        if(!$id||!in_array($new_role,['admin','user'])) jres(['success'=>false,'message'=>'Data tidak valid.']);
        if($id==uid()) jres(['success'=>false,'message'=>'Tidak bisa mengubah role akun sendiri.']);
        $c=db();
        $st=$c->prepare("UPDATE users SET role=? WHERE id=?");
        $st->bind_param('si',$new_role,$id); $st->execute();
        jres($st->affected_rows>0 ? ['success'=>true] : ['success'=>false,'message'=>'User tidak ditemukan.']);

    // ── HAPUS USER (admin) ───────────────────────────────────────
    case 'user_hapus':
        if(role()!=='admin') jres(['success'=>false,'message'=>'Akses ditolak.'],403);
        $id=(int)($_POST['id']??0);
        if(!$id) jres(['success'=>false,'message'=>'ID tidak valid.']);
        if($id==uid()) jres(['success'=>false,'message'=>'Tidak bisa menghapus akun sendiri.']);
        $c=db();
        $st=$c->prepare("DELETE FROM users WHERE id=?");
        $st->bind_param('i',$id); $st->execute();
        jres($st->affected_rows>0 ? ['success'=>true] : ['success'=>false,'message'=>'User tidak ditemukan.']);

    // ── LOGIN LOGS (admin) ───────────────────────────────────────
    case 'login_logs':
        if(role()!=='admin') jres(['success'=>false,'message'=>'Akses ditolak.'],403);
        $r=db()->query("SELECT * FROM login_logs ORDER BY waktu DESC LIMIT 200");
        $data=[]; while($row=$r->fetch_assoc()) $data[]=$row;
        jres(['success'=>true,'data'=>$data]);

    default:
        jres(['success'=>false,'message'=>'Aksi tidak dikenal.'],400);
    }
    exit;
}
// ================================================================
//  RENDER HTML HALAMAN
// ================================================================
?>
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Promosi Kesehatan — Obgyn</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,600;0,700;1,600&family=Plus+Jakarta+Sans:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <style>
    /* ============ LOGIN & REGISTER OVERLAY ============ */
    #loginOverlayWrapper {
      position:fixed;top:0;left:0;width:100%;height:100%;
      background:linear-gradient(135deg,#0d1f3c 0%,#1a3a6b 50%,#1e4a7a 100%);
      z-index:99999;display:flex;align-items:center;justify-content:center;
      padding:20px;transition:opacity 0.4s ease,visibility 0.4s ease;overflow-y:auto;
    }
    #loginOverlayWrapper.hidden{opacity:0;visibility:hidden;pointer-events:none;}
/* Anti-flicker: kalau PHP tahu sudah login, overlay langsung invisible tanpa animasi */
#loginOverlayWrapper.hidden-instant{display:none!important;}
    .login-box-orig{
      background:rgba(255,255,255,0.08);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);
      border:1px solid rgba(255,255,255,0.15);border-radius:24px;padding:40px 35px;
      width:100%;max-width:420px;max-height:90vh;overflow-y:auto;
      box-shadow:0 25px 60px rgba(0,0,0,0.35);animation:loginSlideUp 0.6s ease-out;
    }
    .login-box-orig::-webkit-scrollbar{width:8px}
    .login-box-orig::-webkit-scrollbar-track{background:rgba(255,255,255,0.1);border-radius:4px}
    .login-box-orig::-webkit-scrollbar-thumb{background:rgba(224,181,216,0.5);border-radius:4px}
    @keyframes loginSlideUp{from{opacity:0;transform:translateY(40px)}to{opacity:1;transform:translateY(0)}}
    .login-logo-orig{text-align:center;margin-bottom:25px;}
    .login-logo-orig img{height:60px;filter:drop-shadow(0 4px 12px rgba(0,0,0,0.2));}
    .login-title-orig{text-align:center;color:white;font-family:'Playfair Display',serif;font-size:1.6rem;font-weight:700;margin-bottom:6px;}
    .login-subtitle-orig{text-align:center;color:rgba(255,255,255,0.6);font-size:0.9rem;margin-bottom:28px;}
    .login-input-group-orig{margin-bottom:18px;}
    .login-input-group-orig label{display:block;color:rgba(255,255,255,0.75);font-size:0.8rem;font-weight:600;margin-bottom:8px;letter-spacing:0.5px;text-transform:uppercase;}
    .login-input-wrapper-orig{position:relative;}
    .login-input-wrapper-orig i{position:absolute;left:16px;top:50%;transform:translateY(-50%);color:rgba(255,255,255,0.4);font-size:1rem;pointer-events:none;}
    .login-input-orig{
      width:100%;padding:13px 45px 13px 45px;background:rgba(255,255,255,0.1);
      border:1.5px solid rgba(255,255,255,0.2);border-radius:12px;
      color:white;font-size:0.95rem;outline:none;transition:all 0.25s;
    }
    .login-input-orig:-webkit-autofill,.login-input-orig:-webkit-autofill:hover,.login-input-orig:-webkit-autofill:focus{
      -webkit-text-fill-color:white!important;
      -webkit-box-shadow:0 0 0px 1000px rgba(30,50,100,0.9) inset!important;
      box-shadow:0 0 0px 1000px rgba(30,50,100,0.9) inset!important;
      border-color:#e0b5d8;caret-color:white;
    }
    .login-input-orig::placeholder{color:rgba(255,255,255,0.35);}
    .login-input-orig:focus{border-color:#e0b5d8;background:rgba(255,255,255,0.15);box-shadow:0 0 0 3px rgba(224,181,216,0.2);}
    .toggle-pw-orig{
      position:absolute;right:14px;top:50%;transform:translateY(-50%);
      background:none;border:none;color:rgba(255,255,255,0.5);cursor:pointer;
      padding:4px;font-size:1rem;transition:color 0.2s;z-index:10;
    }
    .toggle-pw-orig:hover{color:white;}
    .login-options-orig{display:flex;justify-content:space-between;align-items:center;margin:18px 0 24px;}
    .remember-me-orig{display:flex;align-items:center;gap:8px;color:rgba(255,255,255,0.6);font-size:0.85rem;cursor:pointer;}
    .remember-me-orig input{width:16px;height:16px;accent-color:#e0b5d8;cursor:pointer;}
    .forgot-link-orig{color:#e0b5d8;font-size:0.85rem;text-decoration:none;font-weight:600;transition:color 0.2s;}
    .forgot-link-orig:hover{color:#f0c8e8;text-decoration:underline;}
    .btn-login-orig{
      width:100%;padding:14px;background:linear-gradient(135deg,#e0b5d8,#c490b8);
      border:none;border-radius:12px;color:white;font-size:1rem;font-weight:700;
      cursor:pointer;transition:all 0.3s;display:flex;align-items:center;justify-content:center;gap:10px;position:relative;overflow:hidden;
    }
    .btn-login-orig:hover{transform:translateY(-2px);box-shadow:0 12px 35px rgba(196,144,184,0.45);}
    .btn-login-orig:active{transform:translateY(0);}
    .btn-login-orig .spinner-orig{display:none;width:20px;height:20px;border:2.5px solid rgba(255,255,255,0.35);border-top-color:white;border-radius:50%;animation:spin-orig 0.7s linear infinite;}
    .btn-login-orig.loading .btn-text-orig{display:none;}
    .btn-login-orig.loading .spinner-orig{display:block;}
    @keyframes spin-orig{to{transform:rotate(360deg)}}
    .login-error-orig{background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.35);border-radius:10px;padding:10px 14px;margin-bottom:16px;display:none;align-items:center;gap:10px;animation:shake-orig 0.4s ease;}
    .login-error-orig.show{display:flex;}
    .login-error-orig i{color:#fca5a5;font-size:1.1rem;}
    .login-error-orig span{color:#fecaca;font-size:0.85rem;}
    @keyframes shake-orig{0%,100%{transform:translateX(0)}25%{transform:translateX(-6px)}75%{transform:translateX(6px)}}
    .login-divider-orig{display:flex;align-items:center;margin:22px 0;gap:12px;}
    .login-divider-orig::before,.login-divider-orig::after{content:'';flex:1;height:1px;background:rgba(255,255,255,0.15);}
    .login-divider-orig span{color:rgba(255,255,255,0.4);font-size:0.75rem;font-weight:600;text-transform:uppercase;letter-spacing:1px;}
    .login-footer-orig{text-align:center;margin-top:22px;color:rgba(255,255,255,0.5);font-size:0.85rem;}
    .login-footer-orig a{color:#e0b5d8;text-decoration:none;font-weight:600;cursor:pointer;}
    .login-footer-orig a:hover{text-decoration:underline;}
    #registerForm-orig{display:none;}
    .form-title-orig{text-align:center;color:white;font-family:'Playfair Display',serif;font-size:1.4rem;font-weight:700;margin-bottom:20px;}
    .btn-back-login-orig{
      background:rgba(255,255,255,0.1);border:1px solid rgba(255,255,255,0.2);
      color:rgba(255,255,255,0.8);border-radius:10px;padding:8px 16px;
      font-size:0.85rem;cursor:pointer;transition:all 0.2s;display:inline-flex;
      align-items:center;gap:6px;margin-bottom:15px;
    }
    .btn-back-login-orig:hover{background:rgba(255,255,255,0.15);color:white;}
    .btn-register-orig{
      width:100%;padding:14px;background:linear-gradient(135deg,#5bc8f5,#4ba3cc);
      border:none;border-radius:12px;color:white;font-size:1rem;font-weight:700;
      cursor:pointer;transition:all 0.3s;display:flex;align-items:center;justify-content:center;
      gap:10px;position:relative;overflow:hidden;margin-top:10px;
    }
    .btn-register-orig:hover{transform:translateY(-2px);box-shadow:0 12px 35px rgba(91,200,245,0.4);}
    .btn-register-orig.loading .btn-text-reg-orig{display:none;}
    .btn-register-orig.loading .spinner-reg-orig{display:block;}
    .btn-register-orig .spinner-reg-orig{display:none;width:20px;height:20px;border:2.5px solid rgba(255,255,255,0.35);border-top-color:white;border-radius:50%;animation:spin-orig 0.7s linear infinite;}
    .register-success-orig{display:none;text-align:center;padding:20px 0;}
    .register-success-orig.show{display:block;}
    .success-check-orig{width:70px;height:70px;background:linear-gradient(135deg,#2ed573,#7bed9f);border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;animation:bounceIn-orig 0.5s ease;}
    @keyframes bounceIn-orig{0%{transform:scale(0)}50%{transform:scale(1.2)}100%{transform:scale(1)}}
    .success-check-orig i{font-size:2rem;color:white;}
    .register-success-orig h4{color:white;font-family:'Playfair Display',serif;margin-bottom:8px;}
    .register-success-orig p{color:rgba(255,255,255,0.6);font-size:0.9rem;margin-bottom:20px;}
    #loginSuccessOverlay{
      position:fixed;top:0;left:0;width:100%;height:100%;
      background:rgba(13,31,60,0.92);backdrop-filter:blur(8px);
      z-index:99998;display:none;align-items:center;justify-content:center;flex-direction:column;
      text-align:center;padding:20px;
    }
    #loginSuccessOverlay.show{display:flex;animation:fadeIn-orig 0.3s ease;}
    @keyframes fadeIn-orig{from{opacity:0}to{opacity:1}}
    .success-icon-orig{width:90px;height:90px;background:linear-gradient(135deg,#2ed573,#7bed9f);border-radius:50%;display:flex;align-items:center;justify-content:center;margin-bottom:22px;animation:bounceIn-orig 0.5s ease;}
    .success-icon-orig i{font-size:2.5rem;color:white;}
    #loginSuccessOverlay h3{color:white;font-family:'Playfair Display',serif;font-size:1.5rem;margin-bottom:8px;}
    #loginSuccessOverlay p{color:rgba(255,255,255,0.6);font-size:0.95rem;}
    /* ============ END LOGIN OVERLAY ============ */

    :root{--navy:#0d1f3c;--navy2:#132440;--blue-mid:#1a3a6b;--navbar-bg:#a8cce0;--pink:#e0b5d8;--pink-dark:#c490b8;--pink-light:#f5e4f0;--cream:#faf7f4;--gold:#d4a843;}
    *,*::before,*::after{box-sizing:border-box;margin:0;padding:0;}
    html{scroll-behavior:smooth;}
    body{font-family:'Plus Jakarta Sans',sans-serif;background:var(--cream);color:#2a2a2a;overflow-x:hidden;}
    #scroll-progress{position:fixed;top:0;left:0;height:3px;background:linear-gradient(90deg,var(--pink),var(--gold),#5bc8c8);z-index:9999;width:0%;transition:width 0.1s linear;}
    .navbar-custom{background-color:var(--navbar-bg);padding:0;box-shadow:0 2px 20px rgba(0,0,0,0.12);position:sticky;top:0;z-index:1030;transition:all 0.3s ease;}
    .navbar-custom.scrolled{background-color:rgba(168,204,224,0.96);backdrop-filter:blur(12px);box-shadow:0 4px 28px rgba(0,0,0,0.18);}
    .navbar-custom .navbar-brand{color:var(--navy);font-family:'Playfair Display',serif;font-size:1.4rem;padding:10px 20px;display:flex;align-items:center;gap:10px;font-weight:700;}
    .navbar-custom .navbar-brand img{height:40px;width:40px;object-fit:contain;border-radius:50%;background:white;padding:2px;box-shadow:0 2px 8px rgba(0,0,0,0.15);}
    .navbar-custom .nav-link{color:var(--navy)!important;padding:16px 16px!important;font-size:1rem;font-family:'Playfair Display',serif;font-weight:600;position:relative;transition:all 0.2s;}
    .navbar-custom .nav-link::after{content:'';position:absolute;bottom:8px;left:50%;transform:translateX(-50%);width:0;height:2px;background:var(--navy);transition:width 0.3s;border-radius:2px;}
    .navbar-custom .nav-link:hover::after,.navbar-custom .nav-link.active::after{width:55%;}
    .navbar-custom .dropdown-menu{border:none;border-radius:14px;box-shadow:0 12px 40px rgba(0,0,0,0.15);overflow:hidden;margin-top:4px;}
    .navbar-custom .dropdown-item{padding:10px 20px;font-weight:500;font-size:0.9rem;transition:all 0.2s;font-family:'Playfair Display',serif;}
    .navbar-custom .dropdown-item:hover{background:var(--navy);color:white;padding-left:26px;}
    .navbar-custom .search-form input{border:none;border-radius:20px 0 0 20px;padding:7px 16px;font-size:0.87rem;background:rgba(255,255,255,0.8);outline:none;}
    .navbar-custom .search-form input:focus{background:white;}
    .navbar-custom .search-form button{background:var(--navy);border:none;border-radius:0 20px 20px 0;padding:7px 14px;color:white;cursor:pointer;transition:background 0.2s;}
    .navbar-custom .search-form button:hover{background:var(--pink-dark);}
    .navbar-toggler{border-color:rgba(19,36,64,0.4);}
    .navUserArea{display:none;}
    .hero-section{background:linear-gradient(160deg,var(--navy) 0%,var(--blue-mid) 60%,#1e4a7a 100%);color:white;padding:70px 0 0;text-align:center;position:relative;overflow:hidden;}
    .bubbles{position:absolute;top:0;left:0;width:100%;height:100%;overflow:hidden;pointer-events:none;}
    .bubble{position:absolute;border-radius:50%;background:rgba(221,174,211,0.07);animation:floatUp linear infinite;}
    .bubble:nth-child(1){width:60px;height:60px;left:5%;animation-duration:12s;animation-delay:0s}
    .bubble:nth-child(2){width:30px;height:30px;left:15%;animation-duration:9s;animation-delay:2s}
    .bubble:nth-child(3){width:80px;height:80px;left:30%;animation-duration:14s;animation-delay:4s}
    .bubble:nth-child(4){width:20px;height:20px;left:55%;animation-duration:8s;animation-delay:1s}
    .bubble:nth-child(5){width:50px;height:50px;left:70%;animation-duration:11s;animation-delay:3s}
    .bubble:nth-child(6){width:35px;height:35px;left:85%;animation-duration:10s;animation-delay:5s}
    .bubble:nth-child(7){width:90px;height:90px;left:45%;animation-duration:16s;animation-delay:0s;background:rgba(100,180,255,0.04)}
    @keyframes floatUp{0%{transform:translateY(100vh) scale(0.5);opacity:0}10%{opacity:1}90%{opacity:0.5}100%{transform:translateY(-100px) scale(1);opacity:0}}
    .hero-badge{display:inline-block;background:rgba(255,255,255,0.12);border:1px solid rgba(255,255,255,0.2);backdrop-filter:blur(6px);color:white;padding:5px 18px;border-radius:30px;font-size:0.78rem;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:18px;}
    .hero-section h1{font-family:'Playfair Display',serif;font-size:clamp(2rem,5vw,3.2rem);margin-bottom:10px;line-height:1.2;min-height:1.4em;}
    .hero-section h1 .gradient-text{background:linear-gradient(135deg,var(--pink) 0%,var(--gold) 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;}
    .hero-subtitle{font-size:1rem;color:rgba(255,255,255,0.7);margin-bottom:10px;}
    .badge-date{display:inline-block;background:linear-gradient(135deg,var(--pink-dark),var(--pink));color:white;padding:6px 20px;border-radius:30px;font-size:0.82rem;font-weight:600;margin-bottom:30px;box-shadow:0 4px 16px rgba(196,144,184,0.4);}
    .hero-img-wrapper{max-width:220px;width:220px;height:220px;margin:30px auto 40px;border-radius:50%;overflow:hidden;box-shadow:0 0 0 8px rgba(224,181,216,0.3),0 0 0 16px rgba(224,181,216,0.15),0 12px 50px rgba(0,0,0,0.4);background:white;animation:heroReveal 1s ease both,floatBob 4s ease-in-out infinite 1s;}
    .hero-img-wrapper img{width:100%;height:100%;object-fit:cover;object-position:center top;display:block;}
    @keyframes heroReveal{from{opacity:0;transform:scale(0.8)}to{opacity:1;transform:scale(1)}}
    @keyframes floatBob{0%,100%{transform:translateY(0px) scale(1)}50%{transform:translateY(-12px) scale(1.02)}}
    .content-section{background:white;border-radius:20px;padding:34px 38px;box-shadow:0 4px 24px rgba(0,0,0,0.06);transition:box-shadow 0.3s;}
    .content-section:hover{box-shadow:0 8px 40px rgba(0,0,0,0.1);}
    .content-section h2{font-family:'Playfair Display',serif;color:var(--navy);border-left:4px solid var(--pink);padding-left:16px;margin-bottom:18px;font-size:1.45rem;}
    .info-card{background:linear-gradient(135deg,var(--pink-light) 0%,#fff 100%);border-left:4px solid var(--pink);border-radius:12px;padding:16px 20px;margin-bottom:16px;transition:transform 0.2s,box-shadow 0.2s;}
    .info-card:hover{transform:translateX(4px);box-shadow:0 4px 16px rgba(196,144,184,0.2);}
    .info-card h5{color:var(--navy);font-weight:700;font-size:0.93rem;margin-bottom:8px;}
    .info-card ul{padding-left:18px;margin:0;}
    .info-card ul li{font-size:0.86rem;color:#444;line-height:1.8;}
    .focus-card{background:white;border-radius:16px;padding:32px 24px;text-align:center;box-shadow:0 4px 20px rgba(0,0,0,0.06);transition:all 0.3s ease;height:100%;border:1px solid rgba(224,181,216,0.2);display:flex;flex-direction:column;align-items:center;}
    .focus-card:hover{transform:translateY(-8px);box-shadow:0 12px 40px rgba(224,181,216,0.25);border-color:var(--pink);}
    .focus-icon{width:75px;height:75px;background:linear-gradient(135deg,var(--pink-light),var(--pink));border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 20px;font-size:1.8rem;color:var(--navy);box-shadow:0 4px 15px rgba(224,181,216,0.3);flex-shrink:0;}
    .focus-card h5{font-family:'Playfair Display',serif;color:var(--navy);font-size:1.05rem;font-weight:700;margin-bottom:14px;line-height:1.4;min-height:52px;display:flex;align-items:center;justify-content:center;}
    .focus-card p{font-size:0.88rem;color:#666;line-height:1.8;margin:0;flex-grow:1;text-align:justify;hyphens:auto;}
    .sidebar-card{background:white;border-radius:16px;padding:22px;box-shadow:0 4px 20px rgba(0,0,0,0.06);margin-bottom:18px;transition:transform 0.2s,box-shadow 0.2s;}
    .sidebar-card:hover{transform:translateY(-2px);box-shadow:0 8px 28px rgba(0,0,0,0.1);}
    .sidebar-card h5{font-family:'Playfair Display',serif;color:var(--navy);font-size:1rem;border-bottom:2px solid var(--pink-light);padding-bottom:10px;margin-bottom:14px;}
    #live-clock{font-family:'Playfair Display',serif;font-size:2.6rem;font-weight:700;color:var(--navy);text-align:center;letter-spacing:2px;line-height:1;padding:10px 0 4px;}
    #live-date{text-align:center;color:#999;font-size:0.8rem;font-weight:500;}
    .clock-bar{height:4px;border-radius:4px;background:linear-gradient(90deg,var(--pink),var(--navy));transition:width 1s linear;}
    .mini-cal-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:2px;font-size:0.71rem;text-align:center;}
    .mini-cal-grid .day-header{color:var(--pink-dark);font-weight:700;padding:4px 0;}
    .mini-cal-grid .day{padding:4px 2px;border-radius:6px;color:#555;}
    .mini-cal-grid .day.today{background:var(--navy);color:white;font-weight:700;}
    .mini-cal-grid .day.empty{color:transparent;}
    .modal-tim .modal-content{border:none;border-radius:24px;overflow:hidden;}
    .modal-tim .modal-header{background:linear-gradient(135deg,var(--navy),var(--blue-mid));color:white;border:none;padding:22px 28px;}
    .modal-tim .modal-title{font-family:'Playfair Display',serif;font-size:1.4rem;}
    .modal-tim .btn-close{filter:invert(1);}
    .modal-tim .modal-body{padding:30px;background:var(--cream);}
    .tim-card{background:white;border-radius:18px;padding:24px 16px;text-align:center;box-shadow:0 4px 18px rgba(0,0,0,0.07);transition:all 0.3s;height:100%;position:relative;overflow:hidden;}
    .tim-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,var(--pink),var(--navy));}
    .tim-card:hover{transform:translateY(-6px);box-shadow:0 16px 40px rgba(19,36,64,0.15);}
    .tim-card img{width:200px;height:200px;border-radius:50%;object-fit:cover;border:4px solid var(--pink);margin-bottom:14px;box-shadow:0 4px 16px rgba(221,174,211,0.4);display:block;margin-left:auto;margin-right:auto;}
    .tim-card h6{font-family:'Playfair Display',serif;color:var(--navy);font-size:0.95rem;margin-bottom:4px;}
    .tim-card .nim{font-size:0.78rem;color:var(--pink-dark);font-weight:700;}
    .tim-card .gol{display:inline-block;margin-top:8px;background:var(--navy);color:white;padding:2px 14px;border-radius:20px;font-size:0.72rem;}
    footer{background:linear-gradient(135deg,var(--navy) 0%,var(--blue-mid) 100%);color:rgba(255,255,255,0.85);padding:40px 0 24px;position:relative;overflow:hidden;}
    footer::before{content:'';position:absolute;top:-60px;right:-60px;width:200px;height:200px;border-radius:50%;background:rgba(221,174,211,0.07);}
    footer .footer-logo{height:70px;width:auto;filter:drop-shadow(0 2px 8px rgba(0,0,0,0.3));}
    footer p{font-size:0.83rem;margin:0;line-height:1.7;}
    .footer-divider{border-color:rgba(255,255,255,0.1);margin:20px 0 16px;}
    .footer-bottom{font-size:0.75rem;color:rgba(255,255,255,0.4);text-align:center;}
    #back-to-top{position:fixed;bottom:28px;right:28px;width:46px;height:46px;background:var(--navy);color:white;border:none;border-radius:50%;font-size:1rem;cursor:pointer;box-shadow:0 4px 16px rgba(13,31,60,0.4);opacity:0;transform:translateY(20px);transition:all 0.3s;z-index:999;display:flex;align-items:center;justify-content:center;}
    #back-to-top.visible{opacity:1;transform:translateY(0);}
    #back-to-top:hover{background:var(--pink-dark);transform:translateY(-3px);}
    .toast-custom{position:fixed;bottom:82px;right:28px;background:var(--navy);color:white;padding:12px 20px;border-radius:12px;font-size:0.85rem;font-weight:500;box-shadow:0 8px 24px rgba(0,0,0,0.25);z-index:9998;opacity:0;transform:translateX(20px);transition:all 0.4s;pointer-events:none;}
    .toast-custom.show{opacity:1;transform:translateX(0);}
    .reveal{opacity:0;transform:translateY(28px);transition:opacity 0.6s ease,transform 0.6s ease;}
    .reveal.visible{opacity:1;transform:translateY(0);}
    .reveal-delay-1{transition-delay:0.1s;}.reveal-delay-2{transition-delay:0.2s;}.reveal-delay-3{transition-delay:0.3s;}.reveal-delay-4{transition-delay:0.4s;}
    /* MODAL REGISTER */
    .modal-register .modal-content{border:none;border-radius:24px;overflow:hidden;background:var(--navy2);border:2px solid var(--pink);box-shadow:0 0 40px rgba(224,181,216,0.3);}
    .modal-register .modal-header{background:linear-gradient(135deg,var(--navy),var(--blue-mid));border:none;padding:24px 30px;border-bottom:2px solid var(--pink);position:relative;}
    .modal-register .modal-header::after{content:'';position:absolute;bottom:0;left:0;right:0;height:3px;background:linear-gradient(90deg,var(--pink),var(--pink-dark),var(--pink));}
    .modal-register .modal-title{font-family:'Playfair Display',serif;font-size:1.5rem;color:white;font-weight:700;display:flex;align-items:center;gap:10px;}
    .modal-register .modal-title i{color:var(--pink);font-size:1.6rem;}
    .modal-register .btn-close{filter:invert(1);background:rgba(224,181,216,0.2);border-radius:50%;padding:8px;transition:all 0.3s;}
    .modal-register .btn-close:hover{background:rgba(224,181,216,0.4);transform:rotate(90deg);}
    .modal-register .modal-body{padding:28px 30px;background:linear-gradient(180deg,var(--navy2) 0%,#0f1a2e 100%);}
    .modal-register .modal-footer{background:linear-gradient(135deg,rgba(224,181,216,0.1),rgba(196,144,184,0.05));border:none;padding:20px 30px 24px;border-top:1px solid rgba(224,181,216,0.2);}
    .reg-label{font-size:0.72rem;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;color:var(--pink);margin-bottom:8px;display:flex;align-items:center;gap:8px;}
    .reg-label i{font-size:0.9rem;color:var(--pink-dark);}
    .reg-input{width:100%;background:rgba(255,255,255,0.05);border:1.5px solid rgba(224,181,216,0.3);border-radius:12px;padding:13px 16px;color:white;font-size:0.9rem;font-family:'Plus Jakarta Sans',sans-serif;transition:all 0.3s;outline:none;}
    .reg-input::placeholder{color:rgba(224,181,216,0.4);}
    .reg-input:focus{border-color:var(--pink);background:rgba(224,181,216,0.08);box-shadow:0 0 0 4px rgba(224,181,216,0.15),0 0 20px rgba(224,181,216,0.2);transform:translateY(-2px);}
    .reg-input option{background:var(--navy2);color:white;}
    .reg-radio-group{display:flex;gap:12px;flex-wrap:wrap;}
    .reg-radio-label{display:flex;align-items:center;gap:10px;background:rgba(224,181,216,0.08);border:2px solid rgba(224,181,216,0.3);border-radius:12px;padding:12px 20px;cursor:pointer;color:white;font-size:0.9rem;transition:all 0.3s;position:relative;overflow:hidden;}
    .reg-radio-label input[type=radio]{accent-color:var(--pink);width:18px;height:18px;cursor:pointer;}
    .reg-radio-label:has(input:checked){border-color:var(--pink);background:linear-gradient(135deg,rgba(224,181,216,0.25),rgba(196,144,184,0.15));box-shadow:0 0 20px rgba(224,181,216,0.3);transform:translateY(-2px);}
    .btn-kirim{background:linear-gradient(135deg,var(--pink),var(--pink-dark));color:white;border:none;border-radius:12px;padding:12px 32px;font-weight:700;font-size:0.95rem;cursor:pointer;transition:all 0.3s;display:flex;align-items:center;gap:8px;box-shadow:0 4px 15px rgba(224,181,216,0.4);position:relative;overflow:hidden;}
    .btn-kirim:hover{transform:translateY(-3px);box-shadow:0 8px 25px rgba(224,181,216,0.5);}
    .btn-reset-reg{background:rgba(255,255,255,0.08);color:rgba(224,181,216,0.9);border:2px solid rgba(224,181,216,0.3);border-radius:12px;padding:12px 28px;font-weight:600;font-size:0.95rem;cursor:pointer;transition:all 0.3s;display:flex;align-items:center;gap:8px;}
    .btn-reset-reg:hover{background:rgba(224,181,216,0.15);border-color:var(--pink);color:white;transform:translateY(-2px);}
    .reg-success{display:none;text-align:center;padding:30px 20px;}
    .reg-success .checkmark{width:80px;height:80px;background:linear-gradient(135deg,var(--pink),var(--pink-dark));border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 20px;font-size:2.2rem;color:white;box-shadow:0 8px 30px rgba(224,181,216,0.4);animation:successPulse 0.6s ease;}
    @keyframes successPulse{0%{transform:scale(0)}50%{transform:scale(1.2)}100%{transform:scale(1)}}
    /* LOGOUT */
    .btn-logout-nav{display:flex;align-items:center;gap:8px;background:linear-gradient(135deg,rgba(224,181,216,0.2),rgba(196,144,184,0.15));border:1.5px solid rgba(224,181,216,0.5);color:var(--navy)!important;border-radius:20px;padding:6px 18px!important;font-size:0.87rem!important;font-weight:700;cursor:pointer;transition:all 0.3s;font-family:'Plus Jakarta Sans',sans-serif;text-decoration:none;}
    .btn-logout-nav:hover{background:linear-gradient(135deg,#e0b5d8,#c490b8);color:white!important;transform:translateY(-1px);box-shadow:0 4px 14px rgba(196,144,184,0.4);border-color:transparent;}
    .btn-logout-nav i{font-size:0.9rem;}
    .navbar-user-info{font-size:0.78rem;color:var(--navy);opacity:0.7;font-weight:500;max-width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
    /* LOGOUT CONFIRM MODAL */
    #logoutConfirmModal{position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(13,31,60,0.75);backdrop-filter:blur(8px);z-index:99997;display:none;align-items:center;justify-content:center;padding:20px;}
    #logoutConfirmModal.show{display:flex;animation:fadeIn-orig 0.3s ease;}
    .logout-modal-box{background:rgba(255,255,255,0.08);backdrop-filter:blur(20px);border:1px solid rgba(255,255,255,0.15);border-radius:24px;padding:36px 32px;max-width:380px;width:100%;text-align:center;box-shadow:0 25px 60px rgba(0,0,0,0.4);animation:loginSlideUp 0.4s ease-out;}
    .logout-modal-box .logout-icon{width:70px;height:70px;background:linear-gradient(135deg,rgba(239,68,68,0.2),rgba(239,68,68,0.1));border:2px solid rgba(239,68,68,0.4);border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 18px;font-size:1.8rem;color:#fca5a5;}
    .logout-modal-box h4{color:white;font-family:'Playfair Display',serif;font-size:1.3rem;margin-bottom:10px;}
    .logout-modal-box p{color:rgba(255,255,255,0.6);font-size:0.9rem;margin-bottom:26px;line-height:1.6;}
    .logout-modal-actions{display:flex;gap:12px;justify-content:center;}
    .btn-cancel-logout{flex:1;padding:12px;background:rgba(255,255,255,0.1);border:1px solid rgba(255,255,255,0.2);border-radius:12px;color:rgba(255,255,255,0.8);font-size:0.9rem;font-weight:600;cursor:pointer;transition:all 0.2s;}
    .btn-cancel-logout:hover{background:rgba(255,255,255,0.18);color:white;}
    .btn-confirm-logout{flex:1;padding:12px;background:linear-gradient(135deg,#ef4444,#dc2626);border:none;border-radius:12px;color:white;font-size:0.9rem;font-weight:700;cursor:pointer;transition:all 0.3s;box-shadow:0 4px 15px rgba(239,68,68,0.3);}
    .btn-confirm-logout:hover{transform:translateY(-2px);box-shadow:0 8px 25px rgba(239,68,68,0.45);}
    @media(max-width:768px){.content-section{padding:22px 18px;}.hero-section{padding:50px 0 0;}.focus-card{padding:26px 20px;margin-bottom:16px;}.focus-icon{width:65px;height:65px;font-size:1.5rem;margin-bottom:16px;}}
    @media(max-width:576px){#loginOverlayWrapper{align-items:flex-start;padding:10px;}.login-box-orig{max-height:95vh;margin-top:20px;margin-bottom:20px;}}
    .hero-images-row{display:flex;align-items:center;justify-content:center;gap:28px;padding:0 20px;flex-wrap:wrap;}
    .hero-images-row .hero-img-wrapper{margin:30px 0 40px!important;flex-shrink:0;}
    .hero-ginek-wrapper{width:340px;height:200px;border-radius:18px;overflow:hidden;box-shadow:0 0 0 5px rgba(224,181,216,0.3),0 0 0 10px rgba(224,181,216,0.12),0 16px 50px rgba(0,0,0,0.4);background:white;animation:heroReveal 1.1s ease both,floatBob 4s ease-in-out infinite 1.2s;flex-shrink:0;margin:30px 0 40px;border:2px solid rgba(224,181,216,0.35);position:relative;}
    .hero-ginek-wrapper img{width:100%;height:100%;object-fit:cover;object-position:center 20%;display:block;}
    .hero-ginek-label{position:absolute;bottom:-12px;left:50%;transform:translateX(-50%);background:linear-gradient(135deg,var(--pink-dark),var(--pink));color:white;font-size:0.72rem;font-weight:700;padding:4px 16px;border-radius:20px;white-space:nowrap;box-shadow:0 4px 14px rgba(196,144,184,0.45);letter-spacing:0.8px;text-transform:uppercase;}
    @media(max-width:900px){
    .hero-images-row{flex-direction:column;gap:24px;align-items:center;}
    .hero-images-row .hero-img-wrapper{margin:0 auto!important;}
}
  </style>
</head>
<body>

<!-- LOGIN OVERLAY -->
<div id="loginOverlayWrapper" <?= isLoggedIn() ? 'class="hidden"' : '' ?>>
  <div class="login-box-orig">
    <!-- LOGIN FORM -->
    <div id="loginForm-orig">
      <div class="login-logo-orig">
        <img src="logo_no_bg.png" alt="Logo" onerror="this.style.display='none'">
      </div>
      <h2 class="login-title-orig">Selamat Datang</h2>
      <p class="login-subtitle-orig">Silakan masuk untuk mengakses website</p>
      <div class="login-error-orig" id="loginError">
        <i class="fa fa-circle-exclamation"></i>
        <span id="loginErrorMsg">Gmail atau password salah!</span>
      </div>
      <form id="loginFormSubmit" onsubmit="handleLoginOrig(event)">
        <div class="login-input-group-orig">
          <label for="loginEmail">Gmail</label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-envelope"></i>
            <input type="email" id="loginEmail" class="login-input-orig" placeholder="contoh@gmail.com" required autocomplete="email">
          </div>
        </div>
        <div class="login-input-group-orig">
          <label for="loginPassword">Password</label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-lock"></i>
            <input type="password" id="loginPassword" class="login-input-orig" placeholder="Masukkan password" required autocomplete="current-password">
            <button type="button" class="toggle-pw-orig" onclick="togglePw('loginPassword','pwEyeIcon')" style="right:40px;">
            <i class="fa fa-eye" id="pwEyeIcon"></i>
            </button>
          </div>
        </div>
        <div class="login-options-orig">
          <label class="remember-me-orig">
            <input type="checkbox" id="rememberMe">
            <span>Ingat saya</span>
          </label>
          <a href="#" class="forgot-link-orig" onclick="return false;">Lupa password?</a>
        </div>
        <button type="submit" class="btn-login-orig" id="btnLogin">
          <span class="btn-text-orig"><i class="fa fa-right-to-bracket me-2"></i>Masuk</span>
          <div class="spinner-orig"></div>
        </button>
      </form>
      <div class="login-divider-orig"><span>atau</span></div>
      <div class="login-footer-orig">
        Belum punya akun? <a onclick="showRegisterOrig()">Daftar sekarang</a>
      </div>
    </div>

    <!-- REGISTER FORM -->
    <div id="registerForm-orig">
      <button class="btn-back-login-orig" onclick="showLoginOrig()">
        <i class="fa fa-arrow-left"></i> Kembali ke Login
      </button>
      <h3 class="form-title-orig">Selamat Datang di Website Obgyn</h3>
      <p style="text-align:center;color:rgba(255,255,255,0.6);font-size:0.85rem;margin-bottom:20px;">
        Silahkan isi data diri Anda dengan sesuai.
      </p>
      <!-- SUCCESS STATE -->
      <div class="register-success-orig" id="registerSuccess-orig">
        <div class="success-check-orig"><i class="fa fa-check"></i></div>
        <h4>Registrasi Berhasil!</h4>
        <p>Akun Anda telah dibuat. Silakan login dengan gmail dan password yang telah didaftarkan.</p>
        <button class="btn-login-orig" style="background:linear-gradient(135deg,#e0b5d8,#c490b8);margin:0 auto;" onclick="backToLoginAfterReg()">
          <span class="btn-text-orig">Login Sekarang</span>
        </button>
      </div>
      <!-- REGISTER FORM -->
      <form id="registerFormSubmit" onsubmit="handleRegisterOrig(event)" style="display:block;">
        <div class="login-input-group-orig">
          <label>Nama Lengkap <span style="color:#fca5a5">*</span></label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-user"></i>
            <input type="text" id="regNama" class="login-input-orig" placeholder="Masukkan nama lengkap" requiredoninput="this.value=this.value.replace(/[^a-zA-ZÀ-ÿ\s]/g,'')"onkeypress="return /[a-zA-ZÀ-ÿ\s]/.test(event.key)"onpaste="setTimeout(()=>{this.value=this.value.replace(/[^a-zA-ZÀ-ÿ\s]/g,'')},0)">
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>Gmail <span style="color:#fca5a5">*</span></label>
          <div class="login-input-wrapper-orig">
            <i class="fa-brands fa-google" style="color:rgba(255,255,255,0.4);"></i>
            <input type="email" id="regEmail" class="login-input-orig" placeholder="contoh@gmail.com" required autocomplete="email"
              pattern="[a-zA-Z0-9._%+\-]+@gmail\.com"
              title="Hanya email Gmail yang diterima (contoh: nama@gmail.com)"
              oninput="validateGmail(this)">
          </div>
          <div id="gmailHint" style="margin-top:6px;font-size:0.75rem;display:none;"></div>
        </div>
        <div class="login-input-group-orig">
          <label>Tanggal Lahir</label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-calendar"></i>
            <input type="date" id="regTanggalLahir" class="login-input-orig">
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>Usia</label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-hashtag"></i>
            <input type="number" id="regUsia" class="login-input-orig" placeholder="Usia Anda" min="1" max="120">
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>Jenis Kelamin</label>
          <div class="reg-radio-group">
            <label class="reg-radio-label"><input type="radio" name="jk" value="Laki-laki"> Laki-laki</label>
            <label class="reg-radio-label"><input type="radio" name="jk" value="Perempuan"> Perempuan</label>
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>Alamat</label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-location-dot"></i>
            <input type="text" id="regAlamat" class="login-input-orig" placeholder="Alamat lengkap">
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>No. Telepon</label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-phone"></i>
            <input type="tel" id="regTelepon" class="login-input-orig" placeholder="08xx-xxxx-xxxx">
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>Password <span style="color:#fca5a5">*</span></label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-lock"></i>
            <input type="password" id="regPassword" class="login-input-orig" placeholder="Minimal 6 karakter" required minlength="6">
            <button type="button" class="toggle-pw-orig" onclick="togglePw('regPassword','regPwEyeIcon')"style="right:40px;">
              <i class="fa fa-eye" id="regPwEyeIcon"></i>
            </button>
          </div>
        </div>
        <div class="login-input-group-orig">
          <label>Konfirmasi Password <span style="color:#fca5a5">*</span></label>
          <div class="login-input-wrapper-orig">
            <i class="fa fa-lock"></i>
            <input type="password" id="regConfirm" class="login-input-orig" placeholder="Ulangi password" required>
          </div>
        </div>
        <div class="login-error-orig" id="registerError">
          <i class="fa fa-circle-exclamation"></i>
          <span id="registerErrorMsg"></span>
        </div>
        <button type="submit" class="btn-register-orig" id="btnRegister">
          <span class="btn-text-reg-orig"><i class="fa fa-user-plus me-2"></i>Daftar Sekarang</span>
          <div class="spinner-reg-orig"></div>
        </button>
      </form>
    </div>
  </div>
</div>

<!-- Success Overlay After Login -->
<div id="loginSuccessOverlay">
  <div class="success-icon-orig"><i class="fa fa-check"></i></div>
  <h3>Login Berhasil!</h3>
  <p>Mengalihkan ke halaman utama...</p>
</div>

<!-- LOGOUT CONFIRM MODAL -->
<div id="logoutConfirmModal">
  <div class="logout-modal-box">
    <div class="logout-icon"><i class="fa fa-right-from-bracket"></i></div>
    <h4>Keluar dari Website?</h4>
    <p>Anda akan keluar dari sesi ini. Pastikan data penting sudah tersimpan.</p>
    <div class="logout-modal-actions">
      <button class="btn-cancel-logout" onclick="document.getElementById('logoutConfirmModal').classList.remove('show')">Batal</button>
      <button class="btn-confirm-logout" onclick="doLogout()">Ya, Keluar</button>
    </div>
  </div>
</div>

<div id="scroll-progress"></div>

<!-- NAVBAR -->
<nav class="navbar navbar-expand-lg navbar-custom">
  <div class="container-fluid">
    <a class="navbar-brand" href="#">
      <img src="logo kelompok.jpeg" alt="Logo" onerror="this.style.display='none'">
      Obgyn
    </a>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navMenu">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="navMenu">
      <ul class="navbar-nav me-auto">
        <li class="nav-item"><a class="nav-link active" href="#">Home</a></li>
        <li class="nav-item dropdown">
          <a class="nav-link dropdown-toggle" href="#" role="button" data-bs-toggle="dropdown">Jenis Jenis</a>
          <ul class="dropdown-menu">
            <li><a class="dropdown-item" href="#obstetri"><i class="fa fa-heart-pulse me-2" style="color:var(--pink-dark)"></i>Obstetri</a></li>
            <li><a class="dropdown-item" href="#ginekologi"><i class="fa fa-venus me-2" style="color:var(--pink-dark)"></i>Ginekologi</a></li>
          </ul>
        </li>
        <li class="nav-item"><a class="nav-link" style="cursor:pointer" data-bs-toggle="modal" data-bs-target="#modalRegister">Pendaftaran</a></li>
        <li class="nav-item"><a class="nav-link" style="cursor:pointer" data-bs-toggle="modal" data-bs-target="#modalTim"><i class="fa fa-users me-1"></i>Tim</a></li>
      </ul>
      <!-- USER AREA -->
      <div class="d-flex align-items-center gap-2 ms-auto" id="navUserArea" style="display:none!important;">
        <div id="navUserAvatar" style="width:34px;height:34px;border-radius:50%;background:var(--navy);color:white;font-weight:700;font-size:0.72rem;display:flex;align-items:center;justify-content:center;box-shadow:0 2px 8px rgba(13,31,60,0.35);cursor:default;letter-spacing:0.5px;border:2px solid rgba(255,255,255,0.5);flex-shrink:0;"></div>
        <div style="display:flex;flex-direction:column;gap:1px;">
          <span id="navUserName" class="navbar-user-info" style="display:none;"></span>
          <span id="navRoleBadge" style="display:none;"></span>
        </div>
        <button id="riwayatNavBtn" onclick="bukaRiwayat()" style="display:flex;align-items:center;gap:6px;background:linear-gradient(135deg,rgba(196,144,184,0.2),rgba(196,144,184,0.1));border:1.5px solid rgba(196,144,184,0.5);color:var(--navy);border-radius:20px;padding:5px 14px;font-size:0.82rem;font-weight:700;cursor:pointer;font-family:'Plus Jakarta Sans',sans-serif;">
          <i class="fa fa-list-check" style="color:var(--pink-dark)"></i> Pendaftaran Saya
        </button>
        <button id="adminNavBtn" onclick="bukaAdmin()" style="display:none;align-items:center;gap:6px;background:linear-gradient(135deg,rgba(212,168,67,0.2),rgba(212,168,67,0.1));border:1.5px solid rgba(212,168,67,0.5);color:var(--navy);border-radius:20px;padding:5px 14px;font-size:0.82rem;font-weight:700;cursor:pointer;font-family:'Plus Jakarta Sans',sans-serif;">
          <i class="fa fa-database"></i> Admin
        </button>
        <button class="btn-logout-nav" onclick="document.getElementById('logoutConfirmModal').classList.add('show')">
          <i class="fa fa-right-from-bracket"></i> Keluar
        </button>
      </div>
    </div>
  </div>
</nav>

<!-- HERO -->
<div class="hero-section">
  <div class="bubbles"><div class="bubble"></div><div class="bubble"></div><div class="bubble"></div><div class="bubble"></div><div class="bubble"></div><div class="bubble"></div><div class="bubble"></div></div>
  <div class="container position-relative" style="z-index:2">
    <h1 id="heroTitle" class="typewriter"></h1>
    <p class="hero-subtitle">Obstetri &amp; Ginekologi</p>
    </div>
  <div style="display:flex;align-items:center;justify-content:center;gap:40px;flex-wrap:wrap;padding:0 20px;margin-top:0;">

  <!-- Kiri: Obstetri -->
  <div style="display:flex;flex-direction:column;align-items:center;gap:8px;">
    <div style="width:130px;height:130px;border-radius:50%;overflow:hidden;background:white;
      box-shadow:0 0 0 6px rgba(224,181,216,0.28),0 10px 35px rgba(0,0,0,0.35);
      border:2px solid rgba(224,181,216,0.35);
      animation:heroReveal 1s ease both,floatBob 4.5s ease-in-out infinite 0.2s;">
      <img src="Obstetri2.jpeg" alt="Obstetri" style="width:100%;height:100%;object-fit:cover;object-position:center center;display:block;">
    </div>
    <span style="background:linear-gradient(135deg,#c490b8,#e0b5d8);color:white;font-size:0.68rem;font-weight:700;padding:3px 16px;border-radius:20px;text-transform:uppercase;letter-spacing:0.8px;">Obstetri</span>
  </div>

  <!-- CENTER: Badge tanggal + ikon utama -->
  <div style="display:flex;flex-direction:column;align-items:center;gap:10px;">
    <span class="badge-date"><i class="fa fa-calendar me-1"></i> Jember, 27 Februari 2026</span>
    <div class="hero-img-wrapper" style="width:190px;height:190px;max-width:190px;margin:0;">
      <img src="https://previews.123rf.com/images/seydoux/seydoux1607/seydoux160700021/61302262-pregnancy-and-childbirth-obstetrics-gynecology-line-icons-human-embryo-abstract-fetus-symbol.jpg" alt="Obstetri Ginekologi">
    </div>
    <span style="background:linear-gradient(135deg,#1a3a6b,#4a7fb5);color:white;font-size:0.72rem;font-weight:700;padding:4px 20px;border-radius:20px;letter-spacing:0.8px;text-transform:uppercase;">Obgyn</span>
  </div>

  <!-- Kanan: Ginekologi -->
  <div style="display:flex;flex-direction:column;align-items:center;gap:8px;">
    <div style="width:130px;height:130px;border-radius:50%;overflow:hidden;background:white;
      box-shadow:0 0 0 6px rgba(91,200,245,0.22),0 10px 35px rgba(0,0,0,0.35);
      border:2px solid rgba(91,200,245,0.32);
      animation:heroReveal 1.1s ease both,floatBob 4.2s ease-in-out infinite 1.5s;">
      <img src="Ginekologi3.jpeg" alt="Ginekologi" style="width:100%;height:100%;object-fit:cover;object-position:center center;display:block;">
    </div>
    <span style="background:linear-gradient(135deg,#5bc8f5,#4ba3cc);color:white;font-size:0.68rem;font-weight:700;padding:3px 16px;border-radius:20px;text-transform:uppercase;letter-spacing:0.8px;">Ginekologi</span>
  </div>

</div>
<!-- PENUTUP HERO SECTION -->
</div>

<!-- MAIN CONTENT — background putih/cream -->
<div style="background:var(--cream);">
<div class="container py-5">
  <div class="row g-4">
    <div class="col-lg-9">
      <div class="content-section reveal" id="obstetri" style="scroll-margin-top:72px;">
        <h2>Apa itu Obstetri &amp; Ginekologi?</h2>
        <p style="line-height:1.85;color:#444;">Obstetri dan ginekologi (OBGYN) adalah spesialisasi medis yang berfokus pada kesehatan reproduksi wanita. Kedua bidang ini saling terkait dan saling melengkapi satu sama lain, dengan obstetri memperhatikan kehamilan dan persalinan, sedangkan ginekologi berkaitan dengan organ reproduksi wanita di luar kehamilan.</p>
        <div class="row g-3 mt-2">
          <div class="col-md-6"><div class="info-card"><h5><i style="color:var(--pink-dark)"></i>Obstetri</h5><ul><li>Kehamilan</li><li>Laboratorium</li><li>Persalinan</li><li>Pasca persalinan</li></ul></div></div>
          <div class="col-md-6"><div class="info-card"><h5><i style="color:var(--pink-dark)"></i>Ginekologi</h5><ul><li>Vagina</li><li>Rahim</li><li>Ovarium</li><li>Saluran tuba</li></ul></div></div>
        </div>
      </div>
      <div class="content-section mt-4 reveal reveal-delay-1" id="detail-obstetri">
        <h2><i class="fa fa-heart-pulse me-2" style="color:var(--pink-dark)"></i>Obstetri</h2>
        <p style="line-height:1.85;color:#444;text-align:justify;">Obstetri merupakan cabang ilmu kedokteran yang secara khusus mempelajari proses kehamilan, persalinan, dan masa nifas beserta berbagai kondisi fisiologis maupun patologis yang menyertainya. Secara etimologis, istilah obstetri berasal dari bahasa Latin <em>obstetrix</em> yang berarti "perempuan yang membantu proses kelahiran". Dalam konteks modern, obstetri tidak hanya berfokus pada tindakan membantu persalinan, tetapi berkembang menjadi disiplin ilmu klinis yang komprehensif dengan pendekatan promotif, preventif, kuratif, dan rehabilitatif terhadap kesehatan ibu dan janin.</p>
      </div>
      <div class="content-section mt-4 reveal reveal-delay-2">
        <h2 style="text-align:center;border-left:none;padding-left:0;margin-bottom:30px;"><i class="fa fa-stethoscope me-2" style="color:var(--pink-dark);font-size:1rem"></i>Fokus Pelayanan Obstetri</h2>
        <div class="row g-4">
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa-solid fa-person-pregnant"></i></div><h5>Pemeriksaan Kesehatan Ibu</h5><p>Memeriksa kondisi kesehatan yang bisa menimbulkan masalah selama kehamilan: tekanan darah tinggi, diabetes, risiko infeksi, maupun kelainan genetik.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-baby"></i></div><h5>Pemantauan Janin &amp; USG</h5><p>Memantau kondisi janin termasuk rutin melakukan tes USG dan berbagai pemeriksaan perkembangan janin secara berkala.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-apple-whole"></i></div><h5>Konsultasi Diet &amp; Gaya Hidup</h5><p>Memberikan saran tentang diet, olahraga, dan tips sehat lainnya selama masa kehamilan untuk menjaga kesehatan ibu dan janin.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-notes-medical"></i></div><h5>Penanganan Komplikasi Persalinan</h5><p>Menangani masalah persalinan dan komplikasinya: perdarahan, ruptur uteri, sepsis, kelahiran prematur, solusio plasenta, preeklampsia.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-ring"></i></div><h5>Pemeriksaan Pranikah</h5><p>Pemeriksaan kesehatan untuk persiapan pranikah agar calon pasangan dapat mengetahui kondisi kesehatan reproduksi masing-masing.</p></div></div>
        </div>
      </div>
      <div class="content-section mt-4 reveal reveal-delay-3" id="ginekologi" style="scroll-margin-top:80px;">
        <h2><i class="fa fa-venus me-2" style="color:var(--pink-dark)"></i>Ginekologi</h2>
        <p style="line-height:1.85;color:#444;text-align:justify;">Ginekologi adalah cabang ilmu medis yang berfokus pada kesehatan sistem reproduksi wanita, termasuk rahim, ovarium, tuba falopi, dan vagina. Ilmu ini berkaitan erat dengan obstetri, yang menangani kehamilan dan persalinan.</p>
      </div>
      <div class="content-section mt-4 reveal reveal-delay-4">
        <h2 style="text-align:center;border-left:none;padding-left:0;margin-bottom:30px;"><i class="fa fa-stethoscope me-2" style="color:var(--pink-dark);font-size:1rem"></i>Fokus Pelayanan Ginekologi</h2>
        <div class="row g-4">
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-stethoscope"></i></div><h5>Pemeriksaan Kesehatan Reproduksi Wanita</h5><p>Pemeriksaan organ reproduksi secara menyeluruh, pemeriksaan menstruasi dan hormon untuk memastikan kesehatan sistem reproduksi wanita.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-calendar-check"></i></div><h5>Penanganan Gangguan Menstruasi</h5><p>Penanganan nyeri haid (dismenore), haid tidak teratur, dan amenore (tidak haid) untuk kenyamanan dan kesehatan wanita.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-shield-virus"></i></div><h5>Penanganan Infeksi Reproduksi</h5><p>Diagnosis dan pengobatan keputihan patologis, infeksi menular seksual (IMS), serta infeksi vagina dan serviks.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-microscope"></i></div><h5>Deteksi Dini Kanker Reproduksi</h5><p>Skrining kanker serviks, ovarium, dan payudara melalui pemeriksaan pap smear dan IVA untuk pencegahan dini.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-ring"></i></div><h5>Pelayanan Keluarga Berencana (KB)</h5><p>Konseling kontrasepsi, pemilihan metode KB yang tepat, serta pemasangan dan pemantauan alat KB secara berkala.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa-solid fa-vial-circle-check"></i></div><h5>Penanganan Gangguan Kesuburan</h5><p>Pemeriksaan infertilitas, evaluasi kesuburan, dan konseling program kehamilan untuk pasangan yang merencanakan keturunan.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-notes-medical"></i></div><h5>Penanganan Kelainan Organ Reproduksi</h5><p>Diagnosis dan terapi kista ovarium, mioma uteri (fibroid), endometriosis, dan kelainan struktur organ reproduksi lainnya.</p></div></div>
          <div class="col-md-6 col-lg-6"><div class="focus-card"><div class="focus-icon"><i class="fa fa-sun"></i></div><h5>Pelayanan Menopause</h5><p>Edukasi perubahan hormon, penanganan keluhan menopause seperti hot flashes, dan pemeliharaan kesehatan pasca-menopause.</p></div></div>
        </div>
      </div>
    </div>
    <!-- SIDEBAR -->
    <div class="col-lg-3">
      <div style="position:sticky;top:72px;">
        <div class="sidebar-card reveal reveal-delay-1">
          <h5><i class="fa fa-clock me-2" style="color:var(--pink-dark)"></i>Jam Sekarang</h5>
          <div id="live-clock">00:00:00</div>
          <div id="live-date"></div>
          <div style="margin-top:10px;"><div class="clock-bar" id="secondBar" style="width:0%"></div></div>
        </div>
        <div class="sidebar-card reveal reveal-delay-2">
          <h5><i class="fa fa-calendar me-2" style="color:var(--pink-dark)"></i>Kalender</h5>
          <div id="miniCalHeader" style="text-align:center;font-weight:700;color:var(--navy);font-size:0.9rem;margin-bottom:8px;"></div>
          <div class="mini-cal-grid" id="miniCal"></div>
        </div>
      </div>
    </div>
  </div>
</div>
</div><!-- end bg-cream wrapper -->

<!-- FOOTER -->
<footer>
  <div class="container">
    <div class="d-flex flex-column flex-md-row align-items-center justify-content-center gap-4 text-center">
      <img src="logo_no_bg.png" alt="Logo Polije" class="footer-logo">
      <div>
        <p style="font-size:0.95rem;font-weight:600;color:white;margin-bottom:4px;margin-top:20px;">Prodi Promosi Kesehatan — Jurusan Kesehatan</p>
        <p>Politeknik Negeri Jember</p>
      </div>
    </div>
    <hr class="footer-divider">
    <p class="footer-bottom">&copy; 2026 Politeknik Negeri Jember. All rights reserved.</p>
  </div>
</footer>

<!-- MODAL TIM -->
<div class="modal fade modal-tim" id="modalTim" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-xl modal-dialog-centered modal-dialog-scrollable">
    <div class="modal-content">
      <div class="modal-header">
        <h5 class="modal-title"><i class="fa fa-users me-2" style="color:var(--pink)"></i>Tim Kreatif Website</h5>
        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
      </div>
      <div class="modal-body">
        <p class="text-center mb-4" style="font-size:0.88rem;color:#999;">Promosi Kesehatan dengan Edukasi Modern</p>
        <div class="row g-4 justify-content-center">
          <div class="col-6 col-md-3"><div class="tim-card"><img src="Dava1.jpeg" alt="Dava" onerror="makeAvatar(this)"><h6>Dava Keysha Azzahra</h6><div class="nim">G43252139</div><a href="https://www.instagram.com/davaaa.07" target="_blank" class="gol" style="text-decoration:none;display:inline-flex;align-items:center;gap:6px;"><i class="fa-brands fa-instagram"></i> @davaaa.07</a></div></div>
          <div class="col-6 col-md-3"><div class="tim-card"><img src="Erin3.jpeg" alt="Ereine" onerror="makeAvatar(this)"><h6>Ereine Ayu Pratiwi</h6><div class="nim">G43252388</div><a href="https://www.instagram.com/erinayu.prtw" target="_blank" class="gol" style="text-decoration:none;display:inline-flex;align-items:center;gap:6px;"><i class="fa-brands fa-instagram"></i> @erinayu.prtw</a></div></div>
          <div class="col-6 col-md-3"><div class="tim-card"><img src="Ana2.jpeg" alt="Nurdiana" onerror="makeAvatar(this)"><h6>Nurdiana Muthiah</h6><div class="nim">G43252027</div><a href="https://www.instagram.com/hii_nnna" target="_blank" class="gol" style="text-decoration:none;display:inline-flex;align-items:center;gap:6px;"><i class="fa-brands fa-instagram"></i> @hii_nnna</a></div></div>
          <div class="col-6 col-md-3"><div class="tim-card"><img src="Nadia4.jpeg" alt="Nadia" onerror="makeAvatar(this)"><h6>Nadia Wati</h6><div class="nim">G43252262</div><a href="https://www.instagram.com/nayndy_" target="_blank" class="gol" style="text-decoration:none;display:inline-flex;align-items:center;gap:6px;"><i class="fa-brands fa-instagram"></i> @nayndy_</a></div></div>
        </div>
      </div>
      <div class="modal-footer" style="border:none;justify-content:center;padding-bottom:20px;background:var(--cream);">
        <button type="button" class="btn px-5" data-bs-dismiss="modal" style="background:var(--navy);color:white;border-radius:12px;font-weight:600;">Tutup</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL PENDAFTARAN -->
<div class="modal fade modal-register" id="modalRegister" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-lg modal-dialog-centered modal-dialog-scrollable">
    <div class="modal-content">
      <div class="modal-header" style="position:relative;">
          <h5 class="modal-title"><i class="fa fa-user-plus me-2"></i>Form Pendaftaran</h5>
          <button type="button" data-bs-dismiss="modal"style="position:absolute;top:14px;right:16px;background:rgba(224,181,216,0.15);border:1.5px solid rgba(224,181,216,0.4);border-radius:50%;width:34px;height:34px;display:flex;align-items:center;justify-content:center;cursor:pointer;transition:all 0.2s;color:#e0b5d8;font-size:1rem;"onmouseover="this.style.background='rgba(224,181,216,0.35)';this.style.color='#f0c8e8'"onmouseout="this.style.background='rgba(224,181,216,0.15)';this.style.color='#e0b5d8'">
          <i class="fa fa-xmark"></i>
          </button>
          </button>
      </div>
      <div class="modal-body">
        <div class="reg-success" id="regSuccess">
          <div class="checkmark"><i class="fa fa-check"></i></div>
          <h5 style="color:white;font-family:'Playfair Display',serif;margin-bottom:8px;">Pendaftaran Berhasil!</h5>
          <p style="color:rgba(255,255,255,0.8);font-size:1rem;font-weight:700;margin-bottom:4px;">No. Pendaftaran: <span id="regSuccessNo" style="color:#ffd700;font-size:1.1rem;">#0001</span></p>
          <p style="color:rgba(255,255,255,0.6);font-size:0.88rem;margin-bottom:4px;">Data kamu telah tersimpan di database.</p>
          <p style="color:rgba(255,255,255,0.5);font-size:0.82rem;">Pantau status pendaftaranmu di menu <strong style="color:rgba(255,255,255,0.7)">"Pendaftaran Saya"</strong>.</p>
          <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-top:18px;">
            <button class="btn-kirim" style="margin:0;background:rgba(255,255,255,0.15);border:1.5px solid rgba(255,255,255,0.3);" onclick="resetRegForm()"><i class="fa fa-plus me-1"></i> Daftar Lagi</button>
            <button class="btn-kirim" style="margin:0;" onclick="resetRegForm();bootstrap.Modal.getInstance(document.getElementById('modalRegister')).hide();setTimeout(bukaRiwayat,300);"><i class="fa fa-list-check me-1"></i> Lihat Riwayat</button>
          </div>
        </div>
        <div id="regForm">
          <div class="row g-3">
            <div class="col-md-6">
              <div class="reg-label"><i class="fa fa-user"></i> Nama Peserta</div>
              <input type="text" id="reg_nama" class="reg-input" placeholder="Masukkan nama lengkap"oninput="this.value=this.value.replace(/[^a-zA-Z\s]/g,'')"onkeypress="return /[a-zA-Z\s]/.test(event.key)">
            </div>
            <div class="col-md-6">
              <div class="reg-label"><i class="fa fa-calendar"></i> Tanggal Daftar</div>
              <input type="date" id="reg_tgl" class="reg-input">
            </div>
            <div class="col-md-6">
              <div class="reg-label"><i class="fa fa-hospital"></i> Pilih Poli</div>
              <select id="reg_poli" class="reg-input">
                <option value="">-- Pilih Poli --</option>
                <option value="Poli Kandungan (OBGYN)">Poli Kandungan (OBGYN)</option>
                <option value="Poli Kehamilan">Poli Kehamilan</option>
                <option value="Poli USG">Poli USG</option>
                <option value="Poli Persalinan">Poli Persalinan</option>
                <option value="Poli Kesehatan Reproduksi">Poli Kesehatan Reproduksi</option>
                <option value="Poli KB & Konsultasi Fertilitas">Poli KB &amp; Konsultasi Fertilitas</option>
                <option value="Pemeriksaan IVA / Pap Smear">Pemeriksaan IVA / Pap Smear</option>
              </select>
            </div>
            <div class="col-md-6">
              <div class="reg-label"><i class="fa fa-sun"></i> Pilih Sesi</div>
              <select id="reg_sesi" class="reg-input" onchange="autoSelectDokter(this.value)">
                <option value="">-- Pilih Sesi --</option>
                <option value="Pagi">Pagi (07:00 – 10:00)</option>
                <option value="Siang">Siang (10:00 – 13:00)</option>
                <option value="Sore">Sore (13:00 – 16:00)</option>
                <option value="Malam">Malam (16:00 – 20:00)</option>
              </select>
            </div>
            <div class="col-md-6">
              <div class="reg-label"><i class="fa fa-user-doctor"></i> Pilih Tenaga Medis</div>
              <select id="reg_dokter" class="reg-input">
                <option value="">-- Pilih Dokter --</option>
                <option value="Dr. Ury Herdiantari s., Sp.OG, M.Kes.">Dr. Ury Herdiantari s., Sp.OG, M.Kes.</option>
                <option value="Dr. Afiat Aji Wiyaja, Sp.OG">Dr. Afiat Aji Wiyaja, Sp.OG</option>
                <option value="Dr. H.Mohammad Fauzi, Sp.OG">Dr. H.Mohammad Fauzi, Sp.OG</option>
                <option value="Dr. Vera Handayani, Sp.OG">Dr. Vera Handayani, Sp.OG</option>
              </select>
              <div id="reg_dokter_info" style="margin-top:6px;font-size:0.76rem;color:rgba(224,181,216,0.7);display:none;">
                <i class="fa fa-circle-info me-1"></i><span id="reg_dokter_info_text"></span>
              </div>
            </div>
            <div class="col-12">
              <div class="reg-label"><i class="fa fa-notes-medical"></i> Keluhan</div>
              <input type="text" id="reg_keluhan" class="reg-input" placeholder="Contoh: Nyeri, gangguan kehamilan, dll.">
            </div>
            <div class="col-12">
              <div class="reg-label"><i class="fa fa-notes-medical"></i> Riwayat Penyakit</div>
              <input type="text" id="reg_riwayat penyakit" class="reg-input" placeholder="Contoh: hipertensi saat hamil, dll.">
            </div>
            </div>
          <div id="reg_error" style="display:none;margin-top:14px;padding:10px 16px;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);border-radius:10px;color:#fca5a5;font-size:0.85rem;">
            <i class="fa fa-circle-exclamation me-2"></i><span id="reg_error_msg"></span>
          </div>
        </div>
      </div>
      <div class="modal-footer gap-2" id="regModalFooter">
        <button class="btn-reset-reg" onclick="clearRegForm()"><i class="fa fa-rotate"></i> Reset</button>
        <button class="btn-kirim" onclick="submitRegister()"><i class="fa fa-paper-plane"></i> Kirim</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL RIWAYAT PENDAFTARAN USER -->
<div class="modal fade" id="modalRiwayat" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-xl modal-dialog-centered modal-dialog-scrollable">
    <div class="modal-content" style="border-radius:20px;overflow:hidden;">
      <div class="modal-header" style="background:linear-gradient(135deg,var(--navy),var(--blue-mid));color:white;border:none;padding:18px 28px;">
        <h5 class="modal-title" style="font-family:'Playfair Display',serif;font-size:1.2rem;"><i class="fa fa-list-check me-2" style="color:var(--pink)"></i>Riwayat Pendaftaran Saya</h5>
        <button type="button" class="btn-close ms-auto" data-bs-dismiss="modal" style="filter:invert(1)"></button>
      </div>
      <div class="modal-body" style="background:var(--cream);padding:24px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:10px;">
          <span id="riwayatJumlah" style="font-size:0.85rem;color:#666;"></span>
          <button onclick="new bootstrap.Modal(document.getElementById('modalRegister')).show();bootstrap.Modal.getInstance(document.getElementById('modalRiwayat')).hide();" style="background:linear-gradient(135deg,var(--pink-dark),var(--pink));border:none;color:white;border-radius:10px;padding:7px 18px;font-size:0.82rem;font-weight:600;cursor:pointer;"><i class="fa fa-plus me-1"></i>Daftar Baru</button>
        </div>
        <div id="riwayatLoading" style="text-align:center;padding:40px;color:#aaa;"><i class="fa fa-spinner fa-spin" style="font-size:1.5rem;margin-bottom:10px;display:block;"></i>Memuat data...</div>
        <div style="overflow-x:auto;display:none;" id="riwayatTableWrap">
          <table style="width:100%;border-collapse:collapse;font-size:0.85rem;background:white;border-radius:14px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.06);">
            <thead><tr style="background:var(--navy);color:white;">
              <th style="padding:12px 14px;">#</th>
              <th style="padding:12px 14px;">Nama Peserta</th>
              <th style="padding:12px 14px;">Tgl Daftar</th>
              <th style="padding:12px 14px;">Poli</th>
              <th style="padding:12px 14px;">Dokter</th>
              <th style="padding:12px 14px;">Keluhan</th>
              <th style="padding:12px 14px;">Status</th>
              <th style="padding:12px 14px;">Tgl Dikirim</th>
              <th style="padding:12px 14px;text-align:center;">Aksi</th>
            </tr></thead>
            <tbody id="riwayatTbody"></tbody>
          </table>
        </div>
        <div id="riwayatKosong" style="display:none;text-align:center;padding:40px;color:#aaa;">
          <i class="fa fa-clipboard-list" style="font-size:2.5rem;margin-bottom:12px;display:block;color:var(--pink-dark);opacity:0.4;"></i>
          <p style="font-weight:600;color:#888;">Belum ada pendaftaran.</p>
          <button onclick="new bootstrap.Modal(document.getElementById('modalRegister')).show();bootstrap.Modal.getInstance(document.getElementById('modalRiwayat')).hide();" style="background:linear-gradient(135deg,var(--pink-dark),var(--pink));border:none;color:white;border-radius:10px;padding:8px 22px;font-size:0.85rem;font-weight:600;cursor:pointer;margin-top:8px;"><i class="fa fa-plus me-1"></i>Daftar Sekarang</button>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- MODAL EDIT PENDAFTARAN USER -->
<div class="modal fade" id="modalEditReg" tabindex="-1" aria-hidden="true" data-bs-backdrop="static">
  <div class="modal-dialog modal-lg modal-dialog-centered modal-dialog-scrollable">
    <div class="modal-content" style="border-radius:20px;overflow:hidden;">
      <div class="modal-header" style="background:linear-gradient(135deg,var(--navy),var(--blue-mid));color:white;border:none;padding:18px 28px;">
        <h5 class="modal-title" style="font-family:'Playfair Display',serif;font-size:1.2rem;"><i class="fa fa-pen-to-square me-2" style="color:var(--pink)"></i>Edit Pendaftaran</h5>
        <button type="button" class="btn-close ms-auto" data-bs-dismiss="modal" style="filter:invert(1)"></button>
      </div>
      <div class="modal-body" style="background:var(--cream);padding:28px;">
        <div id="editRegAlert" style="display:none;margin-bottom:16px;padding:10px 16px;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);border-radius:10px;color:#dc2626;font-size:0.85rem;">
          <i class="fa fa-circle-exclamation me-2"></i><span id="editRegAlertMsg"></span>
        </div>
        <input type="hidden" id="edit_id">
        <div class="row g-3">
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-user"></i> Nama Peserta</div>
            <input type="text" id="edit_nama" class="reg-input" placeholder="Nama lengkap">
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-calendar"></i> Tanggal Daftar</div>
            <input type="date" id="edit_tgl" class="reg-input">
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-hospital"></i> Pilih Poli</div>
            <select id="edit_poli" class="reg-input">
              <option value="Poli Kandungan (OBGYN)">Poli Kandungan (OBGYN)</option>
              <option value="Poli Kehamilan">Poli Kehamilan</option>
              <option value="Poli USG">Poli USG</option>
              <option value="Poli Persalinan">Poli Persalinan</option>
              <option value="Poli Kesehatan Reproduksi">Poli Kesehatan Reproduksi</option>
              <option value="Poli KB &amp; Konsultasi Fertilitas">Poli KB &amp; Konsultasi Fertilitas</option>
              <option value="Pemeriksaan IVA / Pap Smear">Pemeriksaan IVA / Pap Smear</option>
            </select>
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-user-doctor"></i> Pilih Tenaga Medis</div>
            <select id="edit_dokter" class="reg-input">
              <option value="Dr. Ury Herdiantari s., Sp.OG, M.Kes.">Dr. Ury Herdiantari s., Sp.OG, M.Kes.</option>
              <option value="Dr. Afiat Aji Wiyaja, Sp.OG">Dr. Afiat Aji Wiyaja, Sp.OG</option>
              <option value="Dr. H.Mohammad Fauzi, Sp.OG">Dr. H.Mohammad Fauzi, Sp.OG</option>
              <option value="Dr. Vera Handayani, Sp.OG">Dr. Vera Handayani, Sp.OG</option>
            </select>
          </div>
          <div class="col-12">
            <div class="reg-label"><i class="fa fa-notes-medical"></i> Keluhan</div>
            <input type="text" id="edit_keluhan" class="reg-input" placeholder="Contoh: Nyeri, gangguan kehamilan, dll.">
          </div>
        </div>
        <p style="margin-top:14px;font-size:0.78rem;color:#f59e0b;"><i class="fa fa-triangle-exclamation me-1"></i>Edit hanya bisa dilakukan selama status masih <strong>Pending</strong>.</p>
      </div>
      <div class="modal-footer" style="border:none;background:var(--cream);padding:0 28px 22px;gap:10px;">
        <button type="button" class="btn-reset-reg" data-bs-dismiss="modal"><i class="fa fa-xmark me-1"></i> Batal</button>
        <button type="button" class="btn-kirim" onclick="simpanEdit()"><i class="fa fa-floppy-disk me-1"></i> Simpan Perubahan</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL EDIT PENDAFTARAN ADMIN (semua status bisa diedit) -->
<div class="modal fade" id="modalEditAdmin" tabindex="-1" aria-hidden="true" data-bs-backdrop="static">
  <div class="modal-dialog modal-lg modal-dialog-centered modal-dialog-scrollable">
    <div class="modal-content" style="border-radius:20px;overflow:hidden;">
      <div class="modal-header" style="background:linear-gradient(135deg,var(--navy),var(--blue-mid));color:white;border:none;padding:18px 28px;">
        <h5 class="modal-title" style="font-family:'Playfair Display',serif;font-size:1.2rem;"><i class="fa fa-pen-to-square me-2" style="color:#5bc8f5"></i>Edit Reservasi (Admin)</h5>
        <button type="button" class="btn-close ms-auto" data-bs-dismiss="modal" style="filter:invert(1)"></button>
      </div>
      <div class="modal-body" style="background:var(--cream);padding:28px;">
        <div id="editAdminAlert" style="display:none;margin-bottom:16px;padding:10px 16px;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);border-radius:10px;color:#dc2626;font-size:0.85rem;">
          <i class="fa fa-circle-exclamation me-2"></i><span id="editAdminAlertMsg"></span>
        </div>
        <input type="hidden" id="editAdmin_id">
        <div class="row g-3">
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-user"></i> Nama Peserta</div>
            <input type="text" id="editAdmin_nama" class="reg-input" placeholder="Nama lengkap">
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-calendar"></i> Tanggal Daftar</div>
            <input type="date" id="editAdmin_tgl" class="reg-input">
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-hospital"></i> Pilih Poli</div>
            <select id="editAdmin_poli" class="reg-input">
              <option value="Poli Kandungan (OBGYN)">Poli Kandungan (OBGYN)</option>
              <option value="Poli Kehamilan">Poli Kehamilan</option>
              <option value="Poli USG">Poli USG</option>
              <option value="Poli Persalinan">Poli Persalinan</option>
              <option value="Poli Kesehatan Reproduksi">Poli Kesehatan Reproduksi</option>
              <option value="Poli KB &amp; Konsultasi Fertilitas">Poli KB &amp; Konsultasi Fertilitas</option>
              <option value="Pemeriksaan IVA / Pap Smear">Pemeriksaan IVA / Pap Smear</option>
            </select>
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-user-doctor"></i> Pilih Tenaga Medis</div>
            <select id="editAdmin_dokter" class="reg-input">
              <option value="Dr. Ury Herdiantari s., Sp.OG, M.Kes.">Dr. Ury Herdiantari s., Sp.OG, M.Kes.</option>
              <option value="Dr. Afiat Aji Wiyaja, Sp.OG">Dr. Afiat Aji Wiyaja, Sp.OG</option>
              <option value="Dr. H.Mohammad Fauzi, Sp.OG">Dr. H.Mohammad Fauzi, Sp.OG</option>
              <option value="Dr. Vera Handayani, Sp.OG">Dr. Vera Handayani, Sp.OG</option>
            </select>
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-circle-dot"></i> Status</div>
            <select id="editAdmin_status" class="reg-input">
              <option value="pending">⏳ Pending</option>
              <option value="konfirmasi">✅ Konfirmasi</option>
              <option value="selesai">🏁 Selesai</option>
              <option value="batal">❌ Batal</option>
            </select>
          </div>
          <div class="col-md-6">
            <div class="reg-label"><i class="fa fa-notes-medical"></i> Keluhan</div>
            <input type="text" id="editAdmin_keluhan" class="reg-input" placeholder="Contoh: Nyeri, gangguan kehamilan, dll.">
          </div>
        </div>
        <p style="margin-top:14px;font-size:0.78rem;color:#3b82f6;"><i class="fa fa-shield-halved me-1"></i>Mode Admin: semua status dapat diedit.</p>
      </div>
      <div class="modal-footer" style="border:none;background:var(--cream);padding:0 28px 22px;gap:10px;">
        <button type="button" class="btn-reset-reg" data-bs-dismiss="modal"><i class="fa fa-xmark me-1"></i> Batal</button>
        <button type="button" class="btn-kirim" onclick="simpanEditAdmin()"><i class="fa fa-floppy-disk me-1"></i> Simpan Perubahan</button>
      </div>
    </div>
  </div>
</div>

<!-- MODAL ADMIN DATABASE -->
<div class="modal fade" id="modalAdmin" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-xl modal-dialog-centered modal-dialog-scrollable">
    <div class="modal-content" style="border-radius:20px;overflow:hidden;">
      <div class="modal-header" style="background:linear-gradient(135deg,var(--navy),var(--blue-mid));color:white;border:none;">
        <ul class="nav nav-tabs border-0" id="adminTabs" style="gap:4px;">
          <li class="nav-item"><button class="nav-link active" style="color:white;border:none;border-radius:10px;padding:6px 18px;background:rgba(255,255,255,0.2);font-weight:600;" onclick="switchAdminTab('reservasi',this)"><i class="fa fa-calendar-check me-1" style="color:var(--pink)"></i>Reservasi</button></li>
          <li class="nav-item"><button class="nav-link" style="color:rgba(255,255,255,0.6);border:none;border-radius:10px;padding:6px 18px;font-weight:600;" onclick="switchAdminTab('users',this)"><i class="fa fa-users-gear me-1" style="color:#5bc8f5"></i>Kelola User</button></li>
          <li class="nav-item"><button class="nav-link" style="color:rgba(255,255,255,0.6);border:none;border-radius:10px;padding:6px 18px;font-weight:600;" onclick="switchAdminTab('logs',this)"><i class="fa fa-clock-rotate-left me-1" style="color:var(--gold)"></i>Log Login</button></li>
        </ul>
        <button type="button" class="btn-close ms-auto" data-bs-dismiss="modal" style="filter:invert(1)"></button>
      </div>
      <div class="modal-body" style="background:var(--cream);padding:24px;">
        <!-- TAB RESERVASI -->
        <div id="tabReservasi">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:10px;">
            <span id="adminJumlah" style="font-size:0.85rem;color:#666;"></span>
            <button onclick="hapusSemuaData()" style="background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);color:#dc2626;border-radius:10px;padding:7px 18px;font-size:0.82rem;font-weight:600;cursor:pointer;"><i class="fa fa-trash me-1"></i>Hapus Semua</button>
          </div>
          <div style="overflow-x:auto;">
            <table id="tabelAdmin" style="width:100%;border-collapse:collapse;font-size:0.85rem;background:white;border-radius:14px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.06);">
              <thead><tr style="background:var(--navy);color:white;">
                <th style="padding:12px 14px;">#</th><th style="padding:12px 14px;">Nama</th>
                <th style="padding:12px 14px;">Tgl Daftar</th><th style="padding:12px 14px;">Poli</th>
                <th style="padding:12px 14px;">Dokter</th><th style="padding:12px 14px;">Keluhan</th>
                <th style="padding:12px 14px;">Status</th><th style="padding:12px 14px;">Waktu</th>
                <th style="padding:12px 14px;text-align:center;">Aksi</th>
              </tr></thead>
              <tbody id="adminTbody"></tbody>
            </table>
          </div>
          <div id="adminKosong" style="display:none;text-align:center;padding:40px;color:#aaa;"><i class="fa fa-inbox" style="font-size:2rem;margin-bottom:10px;display:block;"></i>Belum ada data pendaftaran.</div>
        </div>
        <!-- TAB LOG LOGIN -->
        <div id="tabLogs" style="display:none;">
          <div style="margin-bottom:16px;"><span id="logJumlah" style="font-size:0.85rem;color:#666;"></span></div>
          <div style="overflow-x:auto;">
            <table style="width:100%;border-collapse:collapse;font-size:0.85rem;background:white;border-radius:14px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.06);">
              <thead><tr style="background:var(--navy);color:white;">
                <th style="padding:12px 14px;">#</th><th style="padding:12px 14px;">Nama</th>
                <th style="padding:12px 14px;">Email</th><th style="padding:12px 14px;">Aksi</th>
                <th style="padding:12px 14px;">IP</th><th style="padding:12px 14px;">Waktu</th>
              </tr></thead>
              <tbody id="logTbody"></tbody>
            </table>
          </div>
          <div id="logKosong" style="display:none;text-align:center;padding:40px;color:#aaa;"><i class="fa fa-inbox" style="font-size:2rem;margin-bottom:10px;display:block;"></i>Belum ada log.</div>
        </div>

        <!-- TAB KELOLA USER -->
        <div id="tabUsers" style="display:none;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:10px;">
            <span id="usersJumlah" style="font-size:0.85rem;color:#666;"></span>
          </div>
          <div style="overflow-x:auto;">
            <table style="width:100%;border-collapse:collapse;font-size:0.85rem;background:white;border-radius:14px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.06);">
              <thead><tr style="background:var(--navy);color:white;">
                <th style="padding:12px 14px;">#</th>
                <th style="padding:12px 14px;">Nama</th>
                <th style="padding:12px 14px;">Email</th>
                <th style="padding:12px 14px;">Telepon</th>
                <th style="padding:12px 14px;">Usia</th>
                <th style="padding:12px 14px;">Role</th>
                <th style="padding:12px 14px;">Tgl Daftar</th>
                <th style="padding:12px 14px;text-align:center;">Aksi</th>
              </tr></thead>
              <tbody id="usersTbody"></tbody>
            </table>
          </div>
          <div id="usersKosong" style="display:none;text-align:center;padding:40px;color:#aaa;"><i class="fa fa-inbox" style="font-size:2rem;margin-bottom:10px;display:block;"></i>Belum ada user.</div>
        </div>
      </div>
    </div>
  </div>
</div>

<button id="back-to-top" onclick="window.scrollTo({top:0,behavior:'smooth'})"><i class="fa fa-arrow-up"></i></button>
<div class="toast-custom" id="toast"></div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<script>
// ================================================================
//  SEMUA REQUEST API → index.php (file ini sendiri)
// ================================================================
const API = 'index.php';
// Data sesi langsung dari PHP — tidak perlu fetch ekstra
let currentUser = <?= isLoggedIn()
    ? json_encode(['nama'=>$_SESSION['nama'],'email'=>$_SESSION['email'],'role'=>$_SESSION['role']])
    : 'null' ?>;
// Terapkan overflow dari awal sesuai status login
if (!currentUser) document.body.style.overflow = 'hidden';

async function apiPost(data) {
  const fd = new FormData();
  for (const [k,v] of Object.entries(data)) fd.append(k,v);
  try {
    const res = await fetch(API, { method:'POST', body:fd });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const text = await res.text();
    try { return JSON.parse(text); }
    catch(e) { console.error('Response bukan JSON:', text); return {success:false,message:'Server error: '+text.substring(0,100)}; }
  } catch(err) {
    return {success:false,message:'Gagal menghubungi server. Pastikan XAMPP/Laragon berjalan dan file dibuka melalui localhost.'};
  }
}

// ── Toggle password visibility ──────────────────────────────
function togglePw(inputId, iconId) {
  const inp = document.getElementById(inputId);
  const ico = document.getElementById(iconId);
  if (inp.type==='password') { inp.type='text'; ico.className='fa fa-eye-slash'; }
  else { inp.type='password'; ico.className='fa fa-eye'; }
}

// ── Show/hide forms ──────────────────────────────────────────
function showRegisterOrig() {
  document.getElementById('loginForm-orig').style.display='none';
  document.getElementById('registerForm-orig').style.display='block';
  document.getElementById('registerSuccess-orig').classList.remove('show');
  document.getElementById('registerFormSubmit').style.display='block';
  document.getElementById('registerError').classList.remove('show');
}
function showLoginOrig() {
  document.getElementById('loginForm-orig').style.display='block';
  document.getElementById('registerForm-orig').style.display='none';
}
function backToLoginAfterReg() {
  document.getElementById('registerSuccess-orig').classList.remove('show');
  document.getElementById('registerFormSubmit').style.display='block';
  showLoginOrig();
}

// ── REGISTER ────────────────────────────────────────────────
async function handleRegisterOrig(e) {
  e.preventDefault();
  const nama    = document.getElementById('regNama').value.trim();
  const email   = document.getElementById('regEmail').value.trim().toLowerCase();
  const tgl     = document.getElementById('regTanggalLahir').value;
  const usia    = document.getElementById('regUsia').value.trim();
  const jk      = document.querySelector('input[name="jk"]:checked')?.value || '';
  const alamat  = document.getElementById('regAlamat').value.trim();
  const telepon = document.getElementById('regTelepon').value.trim();
  const pass    = document.getElementById('regPassword').value;
  const confirm = document.getElementById('regConfirm').value;

  const errBox = document.getElementById('registerError');
  const errMsg = document.getElementById('registerErrorMsg');
  const btn    = document.getElementById('btnRegister');

  errBox.classList.remove('show');

  if (!nama)  { errMsg.textContent='Nama wajib diisi.'; errBox.classList.add('show'); return; }
  if (!email) { errMsg.textContent='Email wajib diisi.'; errBox.classList.add('show'); return; }
  if (!email.endsWith('@gmail.com')) { errMsg.textContent='Email harus menggunakan Gmail (@gmail.com).'; errBox.classList.add('show'); return; }
  if (pass.length<6) { errMsg.textContent='Password minimal 6 karakter.'; errBox.classList.add('show'); return; }
  if (pass!==confirm) { errMsg.textContent='Konfirmasi password tidak cocok.'; errBox.classList.add('show'); return; }

  btn.classList.add('loading'); btn.disabled=true;

  const res = await apiPost({action:'register',nama,email,tanggal_lahir:tgl,usia,jenis_kelamin:jk,alamat,telepon,password:pass,confirm});

  btn.classList.remove('loading'); btn.disabled=false;

  if (res.success) {
    document.getElementById('registerFormSubmit').style.display='none';
    document.getElementById('registerSuccess-orig').classList.add('show');
    document.getElementById('registerFormSubmit').reset();
  } else {
    errMsg.textContent = res.message || 'Registrasi gagal.';
    errBox.classList.add('show');
  }
}

// ── LOGIN ────────────────────────────────────────────────────
async function handleLoginOrig(e) {
  e.preventDefault();
  const email = document.getElementById('loginEmail').value.trim().toLowerCase();
  const pass  = document.getElementById('loginPassword').value;

  const errBox = document.getElementById('loginError');
  const errMsg = document.getElementById('loginErrorMsg');
  const btn    = document.getElementById('btnLogin');

  errBox.classList.remove('show');
  btn.classList.add('loading'); btn.disabled=true;

  const res = await apiPost({action:'login',email,password:pass});

  btn.classList.remove('loading'); btn.disabled=false;

  if (res.success) {
    currentUser = {nama:res.nama, email:res.email, role:res.role};
    document.getElementById('loginSuccessOverlay').classList.add('show');
    setTimeout(()=>{
      document.getElementById('loginOverlayWrapper').classList.add('hidden');
      document.getElementById('loginSuccessOverlay').classList.remove('show');
      document.body.style.overflow='';
      showNavUser();
    }, 1600);
  } else {
    errMsg.textContent = res.message || 'Email atau password salah.';
    errBox.classList.add('show');
  }
}

// ── CEK SESI ─────────────────────────────────────────────────
async function checkLoginStatus() {
  const overlay = document.getElementById('loginOverlayWrapper');
  // Jika currentUser sudah diisi dari PHP (inject), langsung tampilkan navbar
  if (currentUser) {
    overlay.classList.add('hidden');
    document.body.style.overflow = '';
    showNavUser();
    showLoginOrig(); // reset form state
    return;
  }
  // Belum login — pastikan overlay tampil
  overlay.classList.remove('hidden');
  document.body.style.overflow = 'hidden';
  showLoginOrig();
  // Verifikasi ulang ke server (opsional, antisipasi session stale)
  try {
    const res  = await fetch(API + '?action=check');
    const data = await res.json();
    if (data.loggedIn) {
      currentUser = {nama:data.nama, email:data.email, role:data.role};
      overlay.classList.add('hidden');
      document.body.style.overflow = '';
      showNavUser();
    }
  } catch(err) {
    // Server tidak aktif — tampilkan pesan
    document.getElementById('loginError').classList.add('show');
    document.getElementById('loginErrorMsg').textContent =
      'Pastikan XAMPP/Laragon aktif & buka via localhost (bukan buka file langsung).';
  }
}

// ── LOGOUT ────────────────────────────────────────────────────
async function doLogout() {
  document.getElementById('logoutConfirmModal').classList.remove('show');
  await apiPost({action:'logout'});
  currentUser=null;
  document.body.style.overflow='hidden';
  const overlay=document.getElementById('loginOverlayWrapper');
  overlay.style.opacity='0'; overlay.classList.remove('hidden');
  setTimeout(()=>{
    overlay.style.opacity='1';
    document.getElementById('loginEmail').value='';
    document.getElementById('loginPassword').value='';
    document.getElementById('loginError').classList.remove('show');
    showLoginOrig();
    document.getElementById('navUserArea').style.display='none';
  },200);
}

// ── TAMPILKAN USER DI NAVBAR ──────────────────────────────────
function showNavUser() {
  if (!currentUser) return;
  const area   = document.getElementById('navUserArea');
  const avatar = document.getElementById('navUserAvatar');
  const uname  = document.getElementById('navUserName');
  const adminBtn = document.getElementById('adminNavBtn');

  const parts  = currentUser.nama.trim().split(' ');
  const init   = parts.length>=2 ? (parts[0][0]+parts[1][0]).toUpperCase() : parts[0].substring(0,2).toUpperCase();
  avatar.textContent = init;
  avatar.title = currentUser.email;
  area.style.cssText = 'display:flex!important;align-items:center;gap:8px;';
  if (adminBtn) adminBtn.style.display = currentUser.role==='admin' ? 'flex' : 'none';
  // Tampilkan badge role
  const roleBadge = document.getElementById('navRoleBadge');
  if (roleBadge) {
    roleBadge.textContent = currentUser.role === 'admin' ? '👑 Admin' : '👤 User';
    roleBadge.style.cssText = `display:inline-block;font-size:0.65rem;font-weight:700;padding:2px 8px;border-radius:20px;background:${currentUser.role==='admin'?'rgba(99,102,241,0.15)':'rgba(34,197,94,0.12)'};color:${currentUser.role==='admin'?'#6366f1':'#16a34a'};border:1px solid ${currentUser.role==='admin'?'rgba(99,102,241,0.3)':'rgba(34,197,94,0.3)'};`;
  }
}

// ── RESERVASI FORM ────────────────────────────────────────────
async function submitRegister() {
  const nama    = document.getElementById('reg_nama').value.trim();
  const tgl     = document.getElementById('reg_tgl').value;
  const poli    = document.getElementById('reg_poli').value;
  const dokter  = document.getElementById('reg_dokter').value;
  const keluhan = document.getElementById('reg_keluhan').value.trim();

  if (!nama) { showRegError('Nama peserta wajib diisi.'); return; }
  if (!tgl)  { showRegError('Tanggal daftar wajib dipilih.'); return; }

  document.getElementById('reg_error').style.display='none';

  const res = await apiPost({action:'reservasi_tambah',nama,tanggal:tgl,poli,dokter,keluhan});
  if (res.success) {
    document.getElementById('regForm').style.display='none';
    document.getElementById('regModalFooter').style.display='none';
    // Tampilkan nomor pendaftaran di pesan sukses
    const successEl = document.getElementById('regSuccess');
    const noEl = document.getElementById('regSuccessNo');
    if (noEl) noEl.textContent = '#' + String(res.id).padStart(4,'0');
    successEl.style.display='block';
    showToast('Pendaftaran #' + String(res.id).padStart(4,'0') + ' berhasil disimpan!');
  } else {
    showRegError(res.message || 'Gagal menyimpan reservasi.');
  }
}
function showRegError(msg) {
  document.getElementById('reg_error').style.display='block';
  document.getElementById('reg_error_msg').textContent=msg;
}
function clearRegForm() {
  ['reg_nama','reg_keluhan'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('reg_tgl').value='';
  document.getElementById('reg_error').style.display='none';
}
function resetRegForm() {
  clearRegForm();
  document.getElementById('regForm').style.display='block';
  document.getElementById('regModalFooter').style.display='flex';
  document.getElementById('regSuccess').style.display='none';
}
document.getElementById('modalRegister').addEventListener('show.bs.modal', resetRegForm);

// ── ADMIN: BUKA ───────────────────────────────────────────────
function bukaAdmin() {
  loadAdminData();
  new bootstrap.Modal(document.getElementById('modalAdmin')).show();
}
function switchAdminTab(tab, btn) {
  document.querySelectorAll('#adminTabs .nav-link').forEach(b=>{
    b.style.background='none'; b.style.color='rgba(255,255,255,0.6)';
  });
  btn.style.background='rgba(255,255,255,0.2)'; btn.style.color='white';
  document.getElementById('tabReservasi').style.display = tab==='reservasi' ? 'block' : 'none';
  document.getElementById('tabLogs').style.display      = tab==='logs'      ? 'block' : 'none';
  document.getElementById('tabUsers').style.display     = tab==='users'     ? 'block' : 'none';
  if (tab==='logs') loadLogData();
  else if (tab==='users') loadUsersData();
  else loadAdminData();
}

// ── ADMIN: BUKA EDIT RESERVASI ────────────────────────────────
function bukaEditAdmin(id, nama, tgl, poli, dokter, keluhan, status) {
  document.getElementById('editAdmin_id').value      = id;
  document.getElementById('editAdmin_nama').value    = nama;
  document.getElementById('editAdmin_tgl').value     = tgl;
  document.getElementById('editAdmin_keluhan').value = keluhan;
  for (let o of document.getElementById('editAdmin_poli').options)   o.selected = (o.value === poli);
  for (let o of document.getElementById('editAdmin_dokter').options) o.selected = (o.value === dokter);
  for (let o of document.getElementById('editAdmin_status').options) o.selected = (o.value === status);
  document.getElementById('editAdminAlert').style.display='none';
  // Tutup modal admin sementara, buka modal edit admin
  const mAdmin = bootstrap.Modal.getInstance(document.getElementById('modalAdmin'));
  if (mAdmin) mAdmin.hide();
  setTimeout(()=>{ new bootstrap.Modal(document.getElementById('modalEditAdmin')).show(); }, 350);
}

// ── ADMIN: SIMPAN EDIT RESERVASI ──────────────────────────────
async function simpanEditAdmin() {
  const id      = document.getElementById('editAdmin_id').value;
  const nama    = document.getElementById('editAdmin_nama').value.trim();
  const tgl     = document.getElementById('editAdmin_tgl').value;
  const poli    = document.getElementById('editAdmin_poli').value;
  const dokter  = document.getElementById('editAdmin_dokter').value;
  const keluhan = document.getElementById('editAdmin_keluhan').value.trim();
  const status  = document.getElementById('editAdmin_status').value;
  const alertEl = document.getElementById('editAdminAlert');
  const alertMsg= document.getElementById('editAdminAlertMsg');

  alertEl.style.display='none';
  if (!nama) { alertMsg.textContent='Nama wajib diisi.'; alertEl.style.display='block'; return; }
  if (!tgl)  { alertMsg.textContent='Tanggal wajib diisi.'; alertEl.style.display='block'; return; }

  const btnSimpan = document.querySelector('#modalEditAdmin .btn-kirim');
  btnSimpan.disabled = true;
  btnSimpan.innerHTML = '<i class="fa fa-spinner fa-spin me-1"></i> Menyimpan...';

  const res = await apiPost({action:'reservasi_edit', id, nama, tanggal:tgl, poli, dokter, keluhan, status_edit:status});

  btnSimpan.disabled = false;
  btnSimpan.innerHTML = '<i class="fa fa-floppy-disk me-1"></i> Simpan Perubahan';

  if (res.success) {
    bootstrap.Modal.getInstance(document.getElementById('modalEditAdmin')).hide();
    showToast('Data reservasi berhasil diperbarui!');
    setTimeout(()=>{ bukaAdmin(); }, 400);
  } else {
    alertMsg.textContent = res.message || 'Gagal menyimpan.';
    alertEl.style.display='block';
  }
}

// ── ADMIN: DATA USER ──────────────────────────────────────────
async function loadUsersData() {
  const tbody  = document.getElementById('usersTbody');
  const kosong = document.getElementById('usersKosong');
  const jumlah = document.getElementById('usersJumlah');
  tbody.innerHTML='<tr><td colspan="8" style="text-align:center;padding:24px;color:#aaa"><i class="fa fa-spinner fa-spin me-2"></i>Memuat data user...</td></tr>';

  const res = await apiPost({action:'user_list'});
  tbody.innerHTML='';
  if (!res.success) { jumlah.textContent='Gagal: '+res.message; return; }

  const data=res.data;
  jumlah.textContent=`Total: ${data.length} user terdaftar`;
  kosong.style.display = data.length ? 'none' : 'block';

  data.forEach((u,i)=>{
    const isAdmin = u.role==='admin';
    const isSelf  = u.id == currentUser?.id;
    tbody.innerHTML+=`<tr style="border-bottom:1px solid #f0f0f0;background:${i%2===0?'#faf7f4':'white'}">
      <td style="padding:10px 12px;color:#888;">${i+1}</td>
      <td style="padding:10px 12px;font-weight:600;color:var(--navy);">${u.nama}${isSelf?'<span style="font-size:0.68rem;background:#e0f2fe;color:#0369a1;border-radius:10px;padding:1px 8px;margin-left:6px;font-weight:600;">Anda</span>':''}</td>
      <td style="padding:10px 12px;color:#555;font-size:0.82rem;">${u.email}</td>
      <td style="padding:10px 12px;color:#666;font-size:0.82rem;">${u.telepon||'-'}</td>
      <td style="padding:10px 12px;color:#666;font-size:0.82rem;">${u.usia||'-'}</td>
      <td style="padding:10px 12px;">
        <span style="background:${isAdmin?'rgba(99,102,241,0.12)':'rgba(34,197,94,0.1)'};color:${isAdmin?'#6366f1':'#16a34a'};border:1px solid ${isAdmin?'rgba(99,102,241,0.3)':'rgba(34,197,94,0.3)'};padding:2px 12px;border-radius:20px;font-size:0.74rem;font-weight:700;">
          ${isAdmin?'👑 Admin':'👤 User'}
        </span>
      </td>
      <td style="padding:10px 12px;color:#999;font-size:0.76rem;">${u.created_at||'-'}</td>
      <td style="padding:8px 10px;white-space:nowrap;">
        ${!isSelf ? `
        <div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:center;">
          <select onchange="updateUserRole(${u.id},this.value)" style="font-size:0.75rem;border:1px solid #ddd;border-radius:8px;padding:3px 6px;background:white;cursor:pointer;color:var(--navy);font-weight:600;">
            <option value="user"  ${u.role==='user' ?'selected':''}>👤 User</option>
            <option value="admin" ${u.role==='admin'?'selected':''}>👑 Admin</option>
          </select>
          <button onclick="hapusUser(${u.id},'${u.nama.replace(/'/g,"\\'")}') " style="background:none;border:none;color:#ef4444;cursor:pointer;font-size:0.9rem;padding:4px;" title="Hapus User"><i class="fa fa-trash"></i></button>
        </div>` : '<span style="font-size:0.75rem;color:#aaa;">—</span>'}
      </td>
    </tr>`;
  });
}

async function updateUserRole(id, newRole) {
  const res = await apiPost({action:'user_update_role', id, role:newRole});
  if (res.success) showToast('Role user berhasil diperbarui!');
  else { alert('Gagal: ' + res.message); loadUsersData(); }
}

async function hapusUser(id, nama) {
  if (!confirm(`Hapus user "${nama}"? Semua data reservasinya juga akan terpengaruh.`)) return;
  const res = await apiPost({action:'user_hapus', id});
  if (res.success) { showToast('User berhasil dihapus.'); loadUsersData(); }
  else alert('Gagal: ' + res.message);
}

// ── ADMIN: DATA RESERVASI ─────────────────────────────────────
async function loadAdminData() {
  const tbody  = document.getElementById('adminTbody');
  const kosong = document.getElementById('adminKosong');
  const jumlah = document.getElementById('adminJumlah');
  tbody.innerHTML='<tr><td colspan="9" style="text-align:center;padding:24px;color:#aaa"><i class="fa fa-spinner fa-spin me-2"></i>Memuat data...</td></tr>';

  const res = await apiPost({action:'reservasi_list'});
  tbody.innerHTML='';
  if (!res.success) { jumlah.textContent='Gagal: '+res.message; return; }

  const db=res.data;
  jumlah.textContent=`Total: ${db.length} pendaftar`;
  document.getElementById('tabelAdmin').style.display = db.length ? 'table' : 'none';
  kosong.style.display = db.length ? 'none' : 'block';

  const statusColors={pending:'#f59e0b',konfirmasi:'#3b82f6',selesai:'#22c55e',batal:'#ef4444'};
  db.forEach((d,i)=>{
    const sc=statusColors[d.status]||'#999';
    tbody.innerHTML+=`<tr style="border-bottom:1px solid #f0f0f0;background:${i%2===0?'#faf7f4':'white'}">
      <td style="padding:10px 12px;color:#888;">${i+1}</td>
      <td style="padding:10px 12px;font-weight:600;color:var(--navy);">${d.nama}</td>
      <td style="padding:10px 12px;">${d.tanggal||'-'}</td>
      <td style="padding:10px 12px;"><span style="background:var(--pink-light);color:var(--pink-dark);padding:2px 10px;border-radius:20px;font-size:0.76rem;font-weight:600;white-space:nowrap;display:inline-block;">${d.poli||'-'}</span></td>
      <td style="padding:10px 12px;font-size:0.82rem;">${d.dokter||'-'}</td>
      <td style="padding:10px 12px;color:#666;font-size:0.82rem;">${d.keluhan||'-'}</td>
      <td style="padding:10px 12px;"><span style="background:${sc}22;color:${sc};border:1px solid ${sc}55;padding:2px 10px;border-radius:20px;font-size:0.75rem;font-weight:700;text-transform:capitalize;white-space:nowrap;display:inline-block;">${d.status}</span></td>
      <td style="padding:10px 12px;color:#999;font-size:0.76rem;">${d.created_at}</td>
      <td style="padding:10px 12px;text-align:center;display:flex;gap:6px;justify-content:center;align-items:center;">
        <button onclick="bukaEditAdmin(${d.id},'${d.nama.replace(/'/g,"\\'")}','${d.tanggal}','${d.poli.replace(/'/g,"\\'")}','${d.dokter.replace(/'/g,"\\'")}','${(d.keluhan||'').replace(/'/g,"\\'")}','${d.status}')"
          style="background:rgba(59,130,246,0.12);border:1px solid rgba(59,130,246,0.3);color:#2563eb;border-radius:8px;padding:4px 10px;font-size:0.78rem;font-weight:600;cursor:pointer;" title="Edit">
          <i class="fa fa-pen"></i> Edit</button>
        <select onchange="updateStatus(${d.id},this.value)" style="font-size:0.75rem;border:1px solid #ddd;border-radius:8px;padding:3px 6px;background:white;cursor:pointer;color:var(--navy);font-weight:600;">
          <option value="pending"    ${d.status==='pending'    ?'selected':''}>⏳ Pending</option>
          <option value="konfirmasi" ${d.status==='konfirmasi' ?'selected':''}>✅ Konfirmasi</option>
          <option value="selesai"    ${d.status==='selesai'    ?'selected':''}>🏁 Selesai</option>
          <option value="batal"      ${d.status==='batal'      ?'selected':''}>❌ Batal</option>
        </select>
        <button onclick="hapusSatuData(${d.id})" style="background:none;border:none;color:#ef4444;cursor:pointer;font-size:0.9rem;padding:4px;" title="Hapus"><i class="fa fa-trash"></i></button>
      </td>
    </tr>`;
  });
}

// ── ADMIN: LOG LOGIN ──────────────────────────────────────────
async function loadLogData() {
  const tbody = document.getElementById('logTbody');
  const kosong= document.getElementById('logKosong');
  const jumlah= document.getElementById('logJumlah');
  tbody.innerHTML='<tr><td colspan="6" style="text-align:center;padding:24px;color:#aaa"><i class="fa fa-spinner fa-spin me-2"></i>Memuat log...</td></tr>';

  const res = await apiPost({action:'login_logs'});
  tbody.innerHTML='';
  if (!res.success) { jumlah.textContent='Gagal: '+res.message; return; }

  const data=res.data;
  jumlah.textContent=`Total: ${data.length} log terakhir`;
  kosong.style.display = data.length ? 'none' : 'block';

  data.forEach((d,i)=>{
    const isLogin=d.aksi==='login';
    tbody.innerHTML+=`<tr style="border-bottom:1px solid #f0f0f0;background:${i%2===0?'#faf7f4':'white'}">
      <td style="padding:10px 12px;color:#888;">${i+1}</td>
      <td style="padding:10px 12px;font-weight:600;color:var(--navy);">${d.nama||'-'}</td>
      <td style="padding:10px 12px;color:#555;font-size:0.82rem;">${d.email}</td>
      <td style="padding:10px 12px;"><span style="background:${isLogin?'rgba(34,197,94,0.12)':'rgba(239,68,68,0.12)'};color:${isLogin?'#16a34a':'#dc2626'};border:1px solid ${isLogin?'rgba(34,197,94,0.3)':'rgba(239,68,68,0.3)'};padding:2px 10px;border-radius:20px;font-size:0.76rem;font-weight:700;">${isLogin?'🔑 Login':'🔒 Logout'}</span></td>
      <td style="padding:10px 12px;color:#999;font-size:0.78rem;">${d.ip_address||'-'}</td>
      <td style="padding:10px 12px;color:#999;font-size:0.78rem;">${d.waktu}</td>
    </tr>`;
  });
}

async function hapusSatuData(id) {
  if (!confirm('Hapus data ini?')) return;
  const res = await apiPost({action:'reservasi_hapus',id});
  if (res.success) loadAdminData(); else alert(res.message);
}
async function hapusSemuaData() {
  if (!confirm('Hapus SEMUA data reservasi?')) return;
  const res = await apiPost({action:'reservasi_hapus_semua'});
  if (res.success) loadAdminData(); else alert(res.message);
}

// ── SMOOTH SCROLL DENGAN OFFSET NAVBAR ───────────────────────
document.querySelectorAll('a[href^="#"]').forEach(link => {
  link.addEventListener('click', function(e) {
    const href = this.getAttribute('href');
    if (!href || href === '#') return;
    const target = document.querySelector(href);
    if (!target) return;
    e.preventDefault();
    const navbarH = document.querySelector('.navbar-custom')?.offsetHeight || 68;
    const top = target.getBoundingClientRect().top + window.scrollY - navbarH - 16;
    window.scrollTo({ top, behavior: 'smooth' });
    // Tutup navbar collapse di mobile
    const collapse = document.getElementById('navMenu');
    if (collapse?.classList.contains('show')) {
      bootstrap.Collapse.getInstance(collapse)?.hide();
    }
  });
});

// ── SCROLL, CLOCK, CALENDAR ─────────────────────────────────
window.addEventListener('scroll',()=>{
  const pct=(window.scrollY/(document.documentElement.scrollHeight-window.innerHeight))*100;
  document.getElementById('scroll-progress').style.width=pct+'%';
  document.querySelector('.navbar-custom').classList.toggle('scrolled',window.scrollY>60);
  document.getElementById('back-to-top').classList.toggle('visible',window.scrollY>300);
});
const heroEl=document.getElementById('heroTitle');
const heroText="Promosi Kesehatan";
let ti=0;
function typeWrite(){if(ti<=heroText.length){heroEl.textContent=heroText.slice(0,ti++);setTimeout(typeWrite,80);}else{heroEl.classList.remove('typewriter');}}
setTimeout(typeWrite,500);
function updateClock(){
  const n=new Date(),pad=v=>String(v).padStart(2,'0');
  document.getElementById('live-clock').textContent=`${pad(n.getHours())}:${pad(n.getMinutes())}:${pad(n.getSeconds())}`;
  const days=['Minggu','Senin','Selasa','Rabu','Kamis','Jumat','Sabtu'];
  const months=['Januari','Februari','Maret','April','Mei','Juni','Juli','Agustus','September','Oktober','November','Desember'];
  document.getElementById('live-date').textContent=`${days[n.getDay()]}, ${n.getDate()} ${months[n.getMonth()]} ${n.getFullYear()}`;
  document.getElementById('secondBar').style.width=((n.getSeconds()/59)*100)+'%';
}
updateClock(); setInterval(updateClock,1000);
function buildCalendar(){
  const n=new Date(),y=n.getFullYear(),m=n.getMonth(),today=n.getDate();
  const mn=['Januari','Februari','Maret','April','Mei','Juni','Juli','Agustus','September','Oktober','November','Desember'];
  const dn=['Min','Sen','Sel','Rab','Kam','Jum','Sab'];
  document.getElementById('miniCalHeader').textContent=`${mn[m]} ${y}`;
  const grid=document.getElementById('miniCal'); grid.innerHTML='';
  dn.forEach(d=>{const el=document.createElement('div');el.className='day-header';el.textContent=d;grid.appendChild(el);});
  const fd=new Date(y,m,1).getDay(),dim=new Date(y,m+1,0).getDate();
  for(let i=0;i<fd;i++){const el=document.createElement('div');el.className='day empty';el.textContent='.';grid.appendChild(el);}
  for(let d=1;d<=dim;d++){const el=document.createElement('div');el.className='day'+(d===today?' today':'');el.textContent=d;grid.appendChild(el);}
}
buildCalendar();
const revObs=new IntersectionObserver(entries=>{entries.forEach(e=>{if(e.isIntersecting){e.target.classList.add('visible');revObs.unobserve(e.target);}});},{threshold:0.08});
document.querySelectorAll('.reveal').forEach(el=>revObs.observe(el));
function showToast(msg){const t=document.getElementById('toast');t.textContent=msg;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2500);}
function makeAvatar(img){
  const name=img.alt||'?';const init=name.split(' ').map(w=>w[0]).join('').substring(0,2).toUpperCase();
  const colors=['#c490b8','#1a2a5e','#e8b86d','#6d9eeb','#e06c75'];
  const color=colors[name.charCodeAt(0)%colors.length];
  const wrap=img.closest('.member-img-wrap')||img.parentElement;
  wrap.innerHTML=`<div style="width:200px;height:200px;border-radius:50%;background:linear-gradient(135deg,${color},#1a2a5e);display:flex;align-items:center;justify-content:center;font-size:2.5rem;font-weight:700;color:#fff;margin:0 auto 14px;border:4px solid #c490b8;">${init}</div>`;
}
document.addEventListener('DOMContentLoaded',()=>{
  document.querySelectorAll('.member-img-wrap img,.tim-card img').forEach(img=>{
    if(!img.complete||img.naturalWidth===0) makeAvatar(img);
    img.onerror=function(){makeAvatar(this);};
  });
  checkLoginStatus();
});

// ── RIWAYAT PENDAFTARAN USER ──────────────────────────────────
function bukaRiwayat() {
  loadRiwayat();
  new bootstrap.Modal(document.getElementById('modalRiwayat')).show();
}
async function loadRiwayat() {
  document.getElementById('riwayatLoading').style.display='block';
  document.getElementById('riwayatTableWrap').style.display='none';
  document.getElementById('riwayatKosong').style.display='none';

  const res = await apiPost({action:'reservasi_saya'});
  document.getElementById('riwayatLoading').style.display='none';

  if (!res.success) {
    document.getElementById('riwayatJumlah').textContent = 'Gagal memuat: ' + res.message;
    return;
  }
  const data = res.data;
  document.getElementById('riwayatJumlah').textContent = `Total: ${data.length} pendaftaran`;

  if (!data.length) {
    document.getElementById('riwayatKosong').style.display='block';
    return;
  }

  document.getElementById('riwayatTableWrap').style.display='block';
  const tbody = document.getElementById('riwayatTbody');
  tbody.innerHTML = '';
  const statusColors = {pending:'#f59e0b',konfirmasi:'#3b82f6',selesai:'#22c55e',batal:'#ef4444'};
  const statusLabel  = {pending:'⏳ Pending',konfirmasi:'✅ Dikonfirmasi',selesai:'🏁 Selesai',batal:'❌ Dibatalkan'};
  data.forEach((d,i) => {
    const sc = statusColors[d.status] || '#999';
    const sl = statusLabel[d.status]  || d.status;
    const isPending = d.status === 'pending';
    // Tombol edit & hapus hanya aktif saat pending
    const btnEdit = isPending
      ? `<button onclick="bukaEdit(${d.id},'${d.nama.replace(/'/g,"\'")}','${d.tanggal}','${d.poli.replace(/'/g,"\'")}','${d.dokter.replace(/'/g,"\'")}','${(d.keluhan||'').replace(/'/g,"\'")}','${d.status}')"
          style="background:rgba(59,130,246,0.12);border:1px solid rgba(59,130,246,0.3);color:#2563eb;border-radius:8px;padding:4px 10px;font-size:0.78rem;font-weight:600;cursor:pointer;" title="Edit">
          <i class="fa fa-pen"></i> Edit</button>`
      : `<button disabled style="background:#f0f0f0;border:1px solid #ddd;color:#bbb;border-radius:8px;padding:4px 10px;font-size:0.78rem;cursor:not-allowed;" title="Hanya bisa edit saat Pending">
          <i class="fa fa-pen"></i> Edit</button>`;
    const btnHapus = isPending
      ? `<button onclick="hapusRiwayat(${d.id})"
          style="background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.3);color:#dc2626;border-radius:8px;padding:4px 10px;font-size:0.78rem;font-weight:600;cursor:pointer;" title="Hapus">
          <i class="fa fa-trash"></i> Hapus</button>`
      : `<button disabled style="background:#f0f0f0;border:1px solid #ddd;color:#bbb;border-radius:8px;padding:4px 10px;font-size:0.78rem;cursor:not-allowed;" title="Tidak bisa dihapus setelah dikonfirmasi">
          <i class="fa fa-trash"></i> Hapus</button>`;
    tbody.innerHTML += `<tr style="border-bottom:1px solid #f0f0f0;background:${i%2===0?'#faf7f4':'white'}">
      <td style="padding:10px 12px;color:#888;">${i+1}</td>
      <td style="padding:10px 12px;font-weight:600;color:var(--navy);">${d.nama}</td>
      <td style="padding:10px 12px;">${d.tanggal||'-'}</td>
      <td style="padding:10px 12px;"><span style="background:var(--pink-light);color:var(--pink-dark);padding:2px 10px;border-radius:20px;font-size:0.76rem;font-weight:600;white-space:nowrap;display:inline-block;">${d.poli||'-'}</span></td>
      <td style="padding:10px 12px;font-size:0.82rem;">${d.dokter||'-'}</td>
      <td style="padding:10px 12px;color:#666;font-size:0.82rem;">${d.keluhan||'-'}</td>
      <td style="padding:10px 12px;"><span style="background:${sc}22;color:${sc};border:1px solid ${sc}55;padding:3px 12px;border-radius:20px;font-size:0.75rem;font-weight:700;white-space:nowrap;display:inline-block;">${sl}</span></td>
      <td style="padding:10px 12px;color:#999;font-size:0.76rem;">${d.created_at}</td>
      <td style="padding:8px 10px;white-space:nowrap;">
        <div style="display:flex;gap:6px;flex-wrap:wrap;">${btnEdit}${btnHapus}</div>
        ${!isPending ? `<div style="font-size:0.7rem;color:#aaa;margin-top:4px;text-align:center;">Status: ${sl}</div>` : ''}
      </td>
    </tr>`;
  });
}

// ── HAPUS RIWAYAT (user, hanya pending) ─────────────────────
async function hapusRiwayat(id) {
  if (!confirm('Hapus pendaftaran ini? Tindakan tidak bisa dibatalkan.')) return;
  const res = await apiPost({action:'reservasi_hapus', id});
  if (res.success) {
    showToast('Pendaftaran berhasil dihapus.');
    loadRiwayat();
  } else {
    alert('Gagal: ' + res.message);
  }
}

// ── BUKA MODAL EDIT ───────────────────────────────────────────
function bukaEdit(id, nama, tgl, poli, dokter, keluhan, status) {
  if (status !== 'pending') {
    alert('Hanya pendaftaran berstatus Pending yang bisa diedit.');
    return;
  }
  document.getElementById('edit_id').value      = id;
  document.getElementById('edit_nama').value    = nama;
  document.getElementById('edit_tgl').value     = tgl;
  document.getElementById('edit_keluhan').value = keluhan;
  // Set pilihan poli & dokter
  const poliSel   = document.getElementById('edit_poli');
  const dokterSel = document.getElementById('edit_dokter');
  for (let o of poliSel.options)   o.selected = (o.value === poli);
  for (let o of dokterSel.options) o.selected = (o.value === dokter);
  document.getElementById('editRegAlert').style.display='none';
  // Tutup modal riwayat, buka modal edit
  const mRiwayat = bootstrap.Modal.getInstance(document.getElementById('modalRiwayat'));
  if (mRiwayat) mRiwayat.hide();
  setTimeout(()=>{ new bootstrap.Modal(document.getElementById('modalEditReg')).show(); }, 350);
}

// ── SIMPAN PERUBAHAN EDIT ─────────────────────────────────────
async function simpanEdit() {
  const id      = document.getElementById('edit_id').value;
  const nama    = document.getElementById('edit_nama').value.trim();
  const tgl     = document.getElementById('edit_tgl').value;
  const poli    = document.getElementById('edit_poli').value;
  const dokter  = document.getElementById('edit_dokter').value;
  const keluhan = document.getElementById('edit_keluhan').value.trim();
  const alertEl = document.getElementById('editRegAlert');
  const alertMsg= document.getElementById('editRegAlertMsg');

  alertEl.style.display='none';
  if (!nama) { alertMsg.textContent='Nama wajib diisi.'; alertEl.style.display='block'; return; }
  if (!tgl)  { alertMsg.textContent='Tanggal wajib diisi.'; alertEl.style.display='block'; return; }

  const btnSimpan = document.querySelector('#modalEditReg .btn-kirim');
  btnSimpan.disabled = true;
  btnSimpan.innerHTML = '<i class="fa fa-spinner fa-spin me-1"></i> Menyimpan...';

  const res = await apiPost({action:'reservasi_edit', id, nama, tanggal:tgl, poli, dokter, keluhan});

  btnSimpan.disabled = false;
  btnSimpan.innerHTML = '<i class="fa fa-floppy-disk me-1"></i> Simpan Perubahan';

  if (res.success) {
    bootstrap.Modal.getInstance(document.getElementById('modalEditReg')).hide();
    showToast('Data pendaftaran berhasil diperbarui!');
    setTimeout(()=>{ bukaRiwayat(); }, 400);
  } else {
    alertMsg.textContent = res.message || 'Gagal menyimpan.';
    alertEl.style.display='block';
  }
}

// ── UPDATE STATUS RESERVASI (admin) ──────────────────────────
async function updateStatus(id, status) {
  const res = await apiPost({action:'reservasi_status', id, status});
  if (res.success) {
    showToast('Status berhasil diperbarui!');
  } else {
    alert('Gagal: ' + res.message);
    loadAdminData(); // reload untuk reset dropdown
  }
}
// ── VALIDASI GMAIL REALTIME ──────────────────────────────────
function validateGmail(input) {
  const hint = document.getElementById('gmailHint');
  const val  = input.value.toLowerCase();
  if (!val) { hint.style.display='none'; return; }
  if (val.endsWith('@gmail.com')) {
    hint.style.display='block';
    hint.style.color='#2ed573';
    hint.innerHTML='<i class="fa fa-circle-check me-1"></i>Email Gmail valid ✓';
    input.style.borderColor='#2ed573';
  } else if (val.includes('@') && !val.endsWith('@gmail.com')) {
    hint.style.display='block';
    hint.style.color='#fca5a5';
    hint.innerHTML='<i class="fa fa-circle-exclamation me-1"></i>Harus menggunakan Gmail (@gmail.com)';
    input.style.borderColor='#ef4444';
  } else {
    hint.style.display='none';
    input.style.borderColor='';
  }
}
// ── AUTO SELECT DOKTER BERDASARKAN SESI ──────────────────────
const sesiDokterMap = {
  'Pagi'  : { dokter: 'Dr. Ury Herdiantari s., Sp.OG, M.Kes.',  info: 'Pagi: Dr. Ury Herdiantari s., Sp.OG, M.Kes. (07:00–10:00)' },
  'Siang' : { dokter: 'Dr. Afiat Aji Wiyaja, Sp.OG',            info: 'Siang: Dr. Afiat Aji Wiyaja, Sp.OG (10:00–13:00)' },
  'Sore'  : { dokter: 'Dr. H.Mohammad Fauzi, Sp.OG',            info: 'Sore: Dr. H.Mohammad Fauzi, Sp.OG (13:00–16:00)' },
  'Malam' : { dokter: 'Dr. Vera Handayani, Sp.OG',              info: 'Malam: Dr. Vera Handayani, Sp.OG (16:00–20:00)' },
};
function autoSelectDokter(sesi) {
  const dokterSel  = document.getElementById('reg_dokter');
  const infoBox    = document.getElementById('reg_dokter_info');
  const infoText   = document.getElementById('reg_dokter_info_text');
  if (!sesi || !sesiDokterMap[sesi]) {
    infoBox.style.display = 'none';
    return;
  }
  const { dokter, info } = sesiDokterMap[sesi];
  for (let o of dokterSel.options) o.selected = (o.value === dokter);
  infoText.textContent = info;
  infoBox.style.display = 'block';
  // Animasi highlight pada dropdown dokter
  dokterSel.style.borderColor = '#e0b5d8';
  dokterSel.style.boxShadow   = '0 0 0 3px rgba(224,181,216,0.3)';
  setTimeout(() => {
    dokterSel.style.borderColor = '';
    dokterSel.style.boxShadow   = '';
  }, 1200);
}
</script>
</body>
</html>