use super::*;
use std::io::Read;
use std::net::TcpListener;
use std::thread::JoinHandle;

/// Server HTTP tiruan: satu balasan per permintaan, dan mengembalikan semua permintaan mentahnya.
fn serve(replies: Vec<&'static str>) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let answer = |reply: &str| {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut chunk = [0; 4096];
            loop {
                let read = stream.read(&mut chunk).unwrap();
                request.push_str(std::str::from_utf8(&chunk[..read]).unwrap());
                if read == 0 || request.starts_with("GET") || request.ends_with('}') {
                    break;
                }
            }
            let (head, body) = reply.split_once("\n\n").unwrap();
            let head = head.replace('\n', "\r\n");
            let length = body.len();
            write!(
                stream,
                "HTTP/1.1 {head}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            )
            .unwrap();
            request
        };
        replies.into_iter().map(answer).collect()
    });
    (url, handle)
}

fn no_code() -> Result<String, String> {
    panic!("kode MFA tidak boleh diminta")
}

#[test]
fn login_keeps_only_the_session_cookie() {
    let (url, server) = serve(vec![
        "200 OK\nSet-Cookie: soar_session=abc.def; Path=/; HttpOnly\nSet-Cookie: lain=1\n\n\
         {\"success\":true,\"user\":{\"username\":\"budi\",\"role\":\"viewer\"}}",
    ]);
    let session = login(&url, "budi", "rahasia", no_code).unwrap();
    assert_eq!(session.cookie, "soar_session=abc.def");
    assert_eq!(session.account, "budi (viewer)");
    let request = server.join().unwrap().remove(0);
    let has_origin = request
        .to_lowercase()
        .contains(&format!("origin: {url}\r\n"));
    assert!(has_origin, "{request}");
}

#[test]
fn login_with_mfa_sends_the_code_and_challenge() {
    let (url, server) = serve(vec![
        "200 OK\n\n{\"success\":true,\"mfa_required\":true,\"mfa_token\":\"tantangan\"}",
        "200 OK\nSet-Cookie: soar_mfa=m; Path=/\nSet-Cookie: soar_session=s; Path=/\n\n\
         {\"success\":true,\"user\":{\"username\":\"ani\",\"role\":\"admin\"}}",
    ]);
    let session = login(&url, "ani", "rahasia", || Ok(" 123456 ".to_owned())).unwrap();
    assert_eq!(session.cookie, "soar_mfa=m; soar_session=s");
    let verify = server.join().unwrap().remove(1);
    assert!(verify.starts_with("POST /api/auth/mfa/verify "));
    assert!(verify.contains("\"123456\"") && verify.contains("\"tantangan\""));
}

#[test]
fn failed_logins_explain_why() {
    let (url, _server) = serve(vec![
        "401 Unauthorized\n\n{\"error\":\"Password \\u001b[31msalah\"}",
        "302 Found\nLocation: https://sso.contoh.id/\n\n",
        "200 OK\n\n{\"success\":true}",
    ]);
    let fail = || login(&url, "budi", "x", no_code).unwrap_err();
    assert_eq!(fail(), "Password \u{fffd}[31msalah");
    assert_eq!(fail(), REDIRECTED);
    assert!(fail().contains("tidak memberi sesi"));
}

#[test]
fn check_tells_an_expired_session_from_an_active_one() {
    let (url, server) = serve(vec![
        "200 OK\n\n{\"authenticated\":true,\"user\":{\"username\":\"budi\",\"role\":\"analyst\"}}",
        "200 OK\n\n{\"authenticated\":false,\"user\":null}",
    ]);
    let session = Session {
        url,
        cookie: "soar_session=s".to_owned(),
        account: "budi (viewer)".to_owned(),
    };
    let active = check(&session).unwrap().unwrap();
    assert_eq!(active.account, "budi (analyst)", "peran harus yang terbaru");
    assert_eq!(check(&session).unwrap(), None);
    let request = server.join().unwrap().remove(0).to_lowercase();
    assert!(request.contains("cookie: soar_session=s\r\n"), "{request}");
}

#[test]
fn plain_http_is_refused_except_on_this_machine() {
    let ok = |url| origin(url, false).unwrap();
    assert_eq!(
        ok("https://soar.contoh.id/login?x=1"),
        "https://soar.contoh.id"
    );
    assert_eq!(ok("http://localhost:3000/"), "http://localhost:3000");
    assert_eq!(ok("http://[::1]:3000"), "http://[::1]:3000");
    let refused = [
        "http://10.0.0.5:3000",
        "http://localhost.jahat.id",
        "https://u:p@soar.contoh.id",
        "soar.contoh.id",
        "ftp://soar.contoh.id",
        "",
    ];
    for url in refused {
        assert!(origin(url, false).is_err(), "{url}");
    }
    assert!(origin("http://10.0.0.5:3000", true).is_ok());
}

#[test]
fn the_session_file_is_private_and_can_be_forgotten() {
    let folder = std::env::temp_dir().join(format!("str8-sesi-{}", std::process::id()));
    let file = folder.join("str8/session.json");
    let session = Session {
        url: "https://soar.contoh.id".to_owned(),
        cookie: "soar_session=s".to_owned(),
        account: "budi (viewer)".to_owned(),
    };
    assert_eq!(load(&file), None);
    save(&file, &session).unwrap();
    // File lama yang terlanjur terbuka untuk umum harus dikunci lagi.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    save(&file, &session).unwrap();
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(load(&file), Some(session));
    assert_eq!(forget(&file), Ok(true));
    assert_eq!(forget(&file), Ok(false));
    std::fs::remove_dir_all(folder).unwrap();
}
