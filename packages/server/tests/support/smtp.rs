//! 测试用最小 SMTP 服务端（明文 + AUTH PLAIN/LOGIN），记录收到的完整邮件原文。
//! 供控制台 SMTP 设置与系统通知集成测试复用。
#![allow(dead_code)]

use base64::Engine as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct FakeSmtpState {
    messages: Vec<String>,
}

pub struct FakeSmtp {
    pub port: u16,
    state: Arc<Mutex<FakeSmtpState>>,
    stop: Arc<AtomicBool>,
}

impl FakeSmtp {
    pub fn messages(&self) -> Vec<String> {
        self.state.lock().unwrap().messages.clone()
    }

    #[allow(dead_code)]
    pub fn clear(&self) {
        self.state.lock().unwrap().messages.clear();
    }
}

impl Drop for FakeSmtp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

pub fn spawn_fake_smtp(expected_user: &str, expected_pass: &str) -> FakeSmtp {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let state = Arc::new(Mutex::new(FakeSmtpState {
        messages: Vec::new(),
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let state_clone = state.clone();
    let stop_clone = stop.clone();
    let expected_user = expected_user.to_string();
    let expected_pass = expected_pass.to_string();
    thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    // Windows 上 nonblocking 监听器接受的连接可能沿用非阻塞标记，显式切回阻塞。
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    handle_fake_smtp(stream, &state_clone, &expected_user, &expected_pass);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    FakeSmtp { port, state, stop }
}

fn handle_fake_smtp(
    stream: TcpStream,
    state: &Arc<Mutex<FakeSmtpState>>,
    expected_user: &str,
    expected_pass: &str,
) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let base64 = base64::engine::general_purpose::STANDARD;
    let send = |writer: &mut TcpStream, line: &str| {
        let _ = writer.write_all(line.as_bytes());
        let _ = writer.flush();
    };
    send(&mut writer, "220 fake.local ESMTP\r\n");
    let mut in_data = false;
    let mut data_lines: Vec<String> = Vec::new();
    let mut login_step = 0u8;
    let mut login_user = String::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap_or(0);
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if in_data {
            if trimmed == "." {
                in_data = false;
                let message = data_lines.join("\r\n");
                state.lock().unwrap().messages.push(message);
                data_lines.clear();
                send(&mut writer, "250 2.0.0 queued\r\n");
            } else if let Some(stuffed) = trimmed.strip_prefix("..") {
                data_lines.push(format!(".{stuffed}"));
            } else {
                data_lines.push(trimmed);
            }
            continue;
        }
        if login_step == 1 {
            login_user =
                String::from_utf8(base64.decode(trimmed).unwrap_or_default()).unwrap_or_default();
            login_step = 2;
            send(&mut writer, "334 UGFzc3dvcmQ6\r\n");
            continue;
        }
        if login_step == 2 {
            let pass =
                String::from_utf8(base64.decode(trimmed).unwrap_or_default()).unwrap_or_default();
            login_step = 0;
            if login_user == expected_user && pass == expected_pass {
                send(&mut writer, "235 2.7.0 Authentication successful\r\n");
            } else {
                send(&mut writer, "535 5.7.8 Authentication failed\r\n");
            }
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            send(
                &mut writer,
                "250-fake.local\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n",
            );
        } else if upper.starts_with("HELO") {
            send(&mut writer, "250 fake.local\r\n");
        } else if let Some(token) = trimmed.strip_prefix("AUTH PLAIN ") {
            let decoded = base64.decode(token.trim()).unwrap_or_default();
            let expected = format!("\0{expected_user}\0{expected_pass}");
            if decoded == expected.as_bytes() {
                send(&mut writer, "235 2.7.0 Authentication successful\r\n");
            } else {
                send(&mut writer, "535 5.7.8 Authentication failed\r\n");
            }
        } else if upper == "AUTH LOGIN" {
            login_step = 1;
            send(&mut writer, "334 VXNlcm5hbWU6\r\n");
        } else if upper.starts_with("MAIL FROM:") {
            send(&mut writer, "250 2.1.0 OK\r\n");
        } else if upper.starts_with("RCPT TO:") {
            send(&mut writer, "250 2.1.5 OK\r\n");
        } else if upper == "DATA" {
            in_data = true;
            send(&mut writer, "354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if upper == "QUIT" {
            send(&mut writer, "221 2.0.0 Bye\r\n");
            break;
        } else {
            send(&mut writer, "502 5.5.1 Command not implemented\r\n");
        }
    }
}
