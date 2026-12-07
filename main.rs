use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
    Terminal,
};

/// Ключ для простого потокового XOR-шифрования трафика (можно изменить под свою команду)
const SECRET_KEY: &[u8] = b"LAN_MESSENGER_SECRET_KEY_2026";
const KNOWN_HOSTS_FILE: &str = "known_hosts.txt";

/// Шифрование / дешифрование текста с кодированием в Hex, чтобы не ломать строковый протокол (\n и |)
fn xor_encrypt_hex(plain: &str) -> String {
    plain
        .as_bytes()
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            let k = SECRET_KEY[i % SECRET_KEY.len()];
            format!("{:02x}", b ^ k)
        })
        .collect()
}

fn xor_decrypt_hex(hex_str: &str) -> Option<String> {
    if hex_str.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex_str.len() / 2);
    for i in (0..hex_str.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex_str[i..i + 2], 16).ok()?;
        let k = SECRET_KEY[(i / 2) % SECRET_KEY.len()];
        bytes.push(byte ^ k);
    }
    String::from_utf8(bytes).ok()
}

/// Расширяемый протокол передачи сообщений
/// Формат по сети: TYPE|SENDER|TARGET|STATUS|REPLY_INFO|ENCRYPTED_PAYLOAD\n
#[derive(Clone, Debug)]
struct Packet {
    msg_type: String,   // MSG, SYS, STATUS
    sender: String,     // Логин Windows отправителя
    target: String,     // ALL или конкретный логин (задел под ЛС)
    status: String,     // ONLINE / AWAY
    reply_info: String, // Зашифрованная цитата ответа или "-"
    payload: String,    // Текст сообщения (в памяти хранится расшифрованным)
}

impl Packet {
    fn new_msg(sender: &str, text: &str, reply_to: Option<&Packet>) -> Self {
        let reply_str = match reply_to {
            Some(r) => {
                let preview: String = r.payload.chars().take(35).collect();
                let suffix = if r.payload.chars().count() > 35 { "..." } else { "" };
                format!("[{}]: {}{}", r.sender, preview, suffix)
            }
            None => "-".to_string(),
        };

        Self {
            msg_type: "MSG".to_string(),
            sender: sender.to_string(),
            target: "ALL".to_string(),
            status: "ONLINE".to_string(),
            reply_info: reply_str,
            payload: text.replace('\n', " "),
        }
    }

    fn new_sys(text: &str) -> Self {
        Self {
            msg_type: "SYS".to_string(),
            sender: "SYSTEM".to_string(),
            target: "ALL".to_string(),
            status: "-".to_string(),
            reply_info: "-".to_string(),
            payload: text.replace('\n', " "),
        }
    }

    fn serialize(&self) -> String {
        let enc_reply = if self.reply_info == "-" {
            "-".to_string()
        } else {
            xor_encrypt_hex(&self.reply_info)
        };
        let enc_payload = xor_encrypt_hex(&self.payload);

        format!(
            "{}|{}|{}|{}|{}|{}\n",
            self.msg_type, self.sender, self.target, self.status, enc_reply, enc_payload
        )
    }

    fn deserialize(raw: &str) -> Option<Self> {
        let parts: Vec<&str> = raw.trim_end().splitn(6, '|').collect();
        if parts.len() < 6 {
            return None;
        }
        let reply_info = if parts[4] == "-" {
            "-".to_string()
        } else {
            xor_decrypt_hex(parts[4]).unwrap_or_else(|| "[Ошибка расшифровки цитаты]".to_string())
        };
        let payload = xor_decrypt_hex(parts[5])
            .unwrap_or_else(|| "[Ошибка расшифровки сообщения]".to_string());

        Some(Self {
            msg_type: parts[0].to_string(),
            sender: parts[1].to_string(),
            target: parts[2].to_string(),
            status: parts[3].to_string(),
            reply_info,
            payload,
        })
    }
}

/// Текстовое поле с поддержкой курсора в символах (Unicode / кириллица / эмодзи) и удаления слов
struct TextInput {
    text: String,
    cursor: usize, // Позиция курсора в количестве Unicode-символов (char)
}

impl TextInput {
    fn new() -> Self {
        Self {
            text: String::new(),
            cursor: 0,
        }
    }

    fn byte_index(&self, char_idx: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_idx)
            .map(|(i, _)| i)
            .unwrap_or_else(|| self.text.len())
    }

    fn insert_char(&mut self, c: char) {
        let idx = self.byte_index(self.cursor);
        self.text.insert(idx, c);
        self.cursor += 1;
    }

    fn insert_str(&mut self, s: &str) {
        let idx = self.byte_index(self.cursor);
        self.text.insert_str(idx, s);
        self.cursor += s.chars().count();
    }

    fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
        }
    }

    fn move_right(&mut self) {
        let len = self.text.chars().count();
        if self.cursor < len {
            self.cursor += 1;
        }
    }

    fn move_home(&mut self) {
        self.cursor = 0;
    }

    fn move_end(&mut self) {
        self.cursor = self.text.chars().count();
    }

    fn move_word_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.text.chars().collect();
        let mut pos = self.cursor;
        while pos > 0 && chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        while pos > 0 && !chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        self.cursor = pos;
    }

    fn move_word_right(&mut self) {
        let chars: Vec<char> = self.text.chars().collect();
        let len = chars.len();
        let mut pos = self.cursor;
        while pos < len && !chars[pos].is_whitespace() {
            pos += 1;
        }
        while pos < len && chars[pos].is_whitespace() {
            pos += 1;
        }
        self.cursor = pos;
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            let start = self.byte_index(self.cursor - 1);
            let end = self.byte_index(self.cursor);
            self.text.replace_range(start..end, "");
            self.cursor -= 1;
        }
    }

    fn delete(&mut self) {
        let len = self.text.chars().count();
        if self.cursor < len {
            let start = self.byte_index(self.cursor);
            let end = self.byte_index(self.cursor + 1);
            self.text.replace_range(start..end, "");
        }
    }

    fn delete_word_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let old_cursor = self.cursor;
        self.move_word_left();
        let start = self.byte_index(self.cursor);
        let end = self.byte_index(old_cursor);
        self.text.replace_range(start..end, "");
    }

    fn delete_word_right(&mut self) {
        let len = self.text.chars().count();
        if self.cursor >= len {
            return;
        }
        let old_cursor = self.cursor;
        self.move_word_right();
        let start = self.byte_index(old_cursor);
        let end = self.byte_index(self.cursor);
        self.text.replace_range(start..end, "");
        self.cursor = old_cursor;
    }

    fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }

    /// Визуальная ширина до курсора (для корректного позиционирования с учетом широких эмодзи)
    fn visual_cursor_offset(&self) -> u16 {
        self.text
            .chars()
            .take(self.cursor)
            .map(|c| if c as u32 > 0x1F000 { 2 } else { 1 })
            .sum()
    }
}

/// Замена текстовых смайликов на Unicode-эмодзи при отправке
fn replace_emoticons(text: &str) -> String {
    text.replace(":)", "😊")
        .replace(":-)", "😊")
        .replace(":(", "☹️")
        .replace(":-(", "☹️")
        .replace(":D", "😄")
        .replace(":-D", "😄")
        .replace(";)", "😉")
        .replace(";-)", "😉")
        .replace(":P", "😛")
        .replace("<3", "❤️")
        .replace("+1", "👍")
        .replace("-1", "👎")
        .replace(":fire:", "🔥")
        .replace(":ok:", "👌")
        .replace(":rocket:", "🚀")
}

/// Работа с файлом known_hosts.txt
fn load_known_hosts() -> Vec<String> {
    fs::read_to_string(KNOWN_HOSTS_FILE)
        .unwrap_or_default()
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn save_known_host(host: &str) {
    let clean = host.trim();
    if clean.is_empty() {
        return;
    }
    let mut hosts = load_known_hosts();
    hosts.retain(|h| h != clean);
    hosts.insert(0, clean.to_string()); // Последний успешный хост ставим наверх
    let _ = fs::write(KNOWN_HOSTS_FILE, hosts.join("\n"));
}

enum AppScreen {
    Menu {
        selected: usize,
        error: Option<String>,
    },
    Connect {
        hosts: Vec<String>,
        selected_host: Option<usize>, // None = фокус на поле ввода нового IP, Some(i) = выбор из списка
        ip_input: TextInput,
        error: Option<String>,
    },
    Chat {
        target_addr: String,
        stream: TcpStream,
        rx: Receiver<Packet>,
        messages: Vec<Packet>,
        input: TextInput,
        selected_msg: Option<usize>, // Выделенное сообщение для ответа
        reply_to: Option<Packet>,    // Сообщение, на которое пишется ответ
        show_emoji_bar: bool,        // Быстрая панель смайликов
    },
}

fn get_windows_username() -> String {
    env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "UnknownUser".to_string())
}

fn start_server(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(format!("0.0.0.0:{}", port))
        .map_err(|e| format!("Ошибка запуска сервера (порт занят?): {}", e))?;

    let clients: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Ok(stream_clone) = stream.try_clone() {
                clients.lock().unwrap().push(stream_clone);
            }

            let clients_ref = Arc::clone(&clients);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();

                while let Ok(bytes) = reader.read_line(&mut line) {
                    if bytes == 0 {
                        break;
                    }
                    let mut list = clients_ref.lock().unwrap();
                    list.retain_mut(|client| client.write_all(line.as_bytes()).is_ok());
                    line.clear();
                }
            });
        }
    });

    Ok(())
}

fn connect_to_chat(addr: &str, username: &str) -> Result<(TcpStream, Receiver<Packet>), String> {
    let mut stream = TcpStream::connect(addr)
        .map_err(|e| format!("Не удалось подключиться к {}: {}", addr, e))?;
    let read_stream = stream
        .try_clone()
        .map_err(|e| format!("Ошибка клонирования сокета: {}", e))?;

    let (tx, rx): (Sender<Packet>, Receiver<Packet>) = mpsc::channel();

    thread::spawn(move || {
        let mut reader = BufReader::new(read_stream);
        let mut line = String::new();
        while let Ok(bytes) = reader.read_line(&mut line) {
            if bytes == 0 {
                let _ = tx.send(Packet::new_sys("Соединение с сервером разорвано."));
                break;
            }
            if let Some(packet) = Packet::deserialize(&line) {
                let _ = tx.send(packet);
            }
            line.clear();
        }
    });

    let join_pkt = Packet::new_sys(&format!("{} вошел в чат 🔒", username));
    let _ = stream.write_all(join_pkt.serialize().as_bytes());

    Ok((stream, rx))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let username = get_windows_username();
    let port = 7878;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut screen = AppScreen::Menu {
        selected: 0,
        error: None,
    };

    const QUICK_EMOJIS: [&str; 9] = ["😊", "😂", "👍", "❤️", "🔥", "🚀", "🤔", "👀", "🎉"];

    loop {
        if let AppScreen::Chat { rx, messages, .. } = &mut screen {
            while let Ok(pkt) = rx.try_recv() {
                if pkt.target == "ALL" || pkt.target == username || pkt.sender == username {
                    messages.push(pkt);
                }
            }
        }

        terminal.draw(|f| {
            let area = f.area();

            match &screen {
                AppScreen::Menu { selected, error } => {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(3),
                            Constraint::Length(6),
                            Constraint::Min(1),
                        ])
                        .split(area);

                    let title = Paragraph::new(format!(
                        " Добро пожаловать, {}! [Шифрование: ВКЛ 🔒] ",
                        username
                    ))
                    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                    .alignment(Alignment::Center)
                    .block(Block::default().borders(Borders::ALL).title(" LAN Messenger "));
                    f.render_widget(title, chunks[0]);

                    let options = [
                        "1. Создать комнату (Запустить сервер и войти)",
                        "2. Подключиться к существующей комнате (known_hosts / новый IP)",
                    ];

                    let items: Vec<ListItem> = options
                        .iter()
                        .enumerate()
                        .map(|(i, &opt)| {
                            if i == *selected {
                                ListItem::new(format!(" > {} ", opt)).style(
                                    Style::default()
                                        .fg(Color::Black)
                                        .bg(Color::Cyan)
                                        .add_modifier(Modifier::BOLD),
                                )
                            } else {
                                ListItem::new(format!("   {} ", opt))
                            }
                        })
                        .collect();

                    let menu = List::new(items).block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" Выберите режим (Стрелки / 1-2 / Enter | Esc - выход) "),
                    );
                    f.render_widget(menu, chunks[1]);

                    if let Some(err) = error {
                        let err_box = Paragraph::new(err.as_str())
                            .style(Style::default().fg(Color::Red))
                            .block(Block::default().borders(Borders::ALL).title(" Ошибка "));
                        f.render_widget(err_box, chunks[2]);
                    }
                }

                AppScreen::Connect {
                    hosts,
                    selected_host,
                    ip_input,
                    error,
                } => {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(3),
                            Constraint::Length(3),
                            Constraint::Min(5),
                            Constraint::Length(3),
                        ])
                        .split(area);

                    let info = Paragraph::new(
                        " Введите новый IP/имя ПК или выберите из known_hosts стрелками Вверх/Вниз",
                    )
                    .style(Style::default().fg(Color::Cyan))
                    .block(Block::default().borders(Borders::ALL).title(" Подключение "));
                    f.render_widget(info, chunks[0]);

                    let input_border_color = if selected_host.is_none() {
                        Color::Yellow
                    } else {
                        Color::DarkGray
                    };
                    let input_box = Paragraph::new(ip_input.text.as_str())
                        .style(Style::default().fg(Color::White))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .border_style(Style::default().fg(input_border_color))
                                .title(" Новый адрес (Enter - подключиться | Esc - назад) "),
                        );
                    f.render_widget(input_box, chunks[1]);

                    if selected_host.is_none() {
                        f.set_cursor_position((
                            chunks[1].x + ip_input.visual_cursor_offset() + 1,
                            chunks[1].y + 1,
                        ));
                    }

                    let host_items: Vec<ListItem> = if hosts.is_empty() {
                        vec![ListItem::new("   (Список known_hosts пока пуст — сохранится после первого подключения)")
                            .style(Style::default().fg(Color::DarkGray))]
                    } else {
                        hosts
                            .iter()
                            .enumerate()
                            .map(|(i, h)| {
                                if *selected_host == Some(i) {
                                    ListItem::new(format!(" > {} ", h)).style(
                                        Style::default()
                                            .fg(Color::Black)
                                            .bg(Color::Yellow)
                                            .add_modifier(Modifier::BOLD),
                                    )
                                } else {
                                    ListItem::new(format!("   {} ", h))
                                }
                            })
                            .collect()
                    };

                    let hosts_box = List::new(host_items).block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" Известные компьютеры (known_hosts.txt) "),
                    );
                    f.render_widget(hosts_box, chunks[2]);

                    if let Some(err) = error {
                        let err_box = Paragraph::new(err.as_str())
                            .style(Style::default().fg(Color::Red))
                            .block(Block::default().borders(Borders::ALL).title(" Ошибка "));
                        f.render_widget(err_box, chunks[3]);
                    }
                }

                AppScreen::Chat {
                    target_addr,
                    messages,
                    input,
                    selected_msg,
                    reply_to,
                    show_emoji_bar,
                    ..
                } => {
                    let reply_height = if reply_to.is_some() { 2 } else { 0 };
                    let emoji_height = if *show_emoji_bar { 3 } else { 0 };

                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(3),            // Шапка
                            Constraint::Min(1),               // История сообщений
                            Constraint::Length(reply_height), // Плашка ответа
                            Constraint::Length(emoji_height), // Панель эмодзи
                            Constraint::Length(3),            // Поле ввода
                        ])
                        .split(area);

                    let header = Paragraph::new(format!(
                        " {} | {} 🔒 | ↑/↓: выделить | Alt+R: ответить | Ctrl+E: смайлы | Esc: выход",
                        username, target_addr
                    ))
                    .style(Style::default().fg(Color::Cyan))
                    .block(Block::default().borders(Borders::ALL).title(" LAN Messenger "));
                    f.render_widget(header, chunks[0]);

                    // Расчет окна видимых сообщений с учетом выделения
                    let visible_height = chunks[1].height.saturating_sub(2) as usize;
                    let total = messages.len();
                    let start_idx = if let Some(sel) = *selected_msg {
                        if sel >= visible_height {
                            sel + 1 - visible_height
                        } else {
                            0
                        }
                    } else {
                        total.saturating_sub(visible_height)
                    };
                    let end_idx = (start_idx + visible_height).min(total);

                    let items: Vec<ListItem> = messages[start_idx..end_idx]
                        .iter()
                        .enumerate()
                        .map(|(offset, m)| {
                            let real_idx = start_idx + offset;
                            let is_selected = *selected_msg == Some(real_idx);

                            let mut lines = Vec::new();
                            if m.reply_info != "-" {
                                lines.push(Line::from(vec![
                                    Span::styled(
                                        format!("  ┌ ↳ Ответ на {}: ", ""),
                                        Style::default().fg(Color::DarkGray),
                                    ),
                                    Span::styled(
                                        &m.reply_info,
                                        Style::default()
                                            .fg(Color::Gray)
                                            .add_modifier(Modifier::ITALIC),
                                    ),
                                ]));
                            }

                            if m.msg_type == "SYS" {
                                lines.push(Line::from(Span::styled(
                                    format!("* {}", m.payload),
                                    Style::default()
                                        .fg(Color::DarkGray)
                                        .add_modifier(Modifier::ITALIC),
                                )));
                            } else {
                                let sender_color = if m.sender == username {
                                    Color::Green
                                } else {
                                    Color::Yellow
                                };
                                lines.push(Line::from(vec![
                                    Span::styled(
                                        format!("[{}] ", m.sender),
                                        Style::default()
                                            .fg(sender_color)
                                            .add_modifier(Modifier::BOLD),
                                    ),
                                    Span::raw(&m.payload),
                                ]));
                            }

                            let mut item = ListItem::new(lines);
                            if is_selected {
                                item = item.style(Style::default().bg(Color::DarkGray));
                            }
                            item
                        })
                        .collect();

                    let chat_title = if selected_msg.is_some() {
                        " Чат [Режим выбора: Alt+R ответить | Esc снять выделение] "
                    } else {
                        " Чат "
                    };
                    let chat_box =
                        List::new(items).block(Block::default().borders(Borders::ALL).title(chat_title));
                    f.render_widget(chat_box, chunks[1]);

                    // Плашка активного ответа (Reply)
                    if let Some(r) = reply_to {
                        let preview: String = r.payload.chars().take(50).collect();
                        let reply_bar = Paragraph::new(format!(
                            " ↳ Ответ для [{}]: {}  (Esc — отменить ответ)",
                            r.sender, preview
                        ))
                        .style(Style::default().fg(Color::Yellow).bg(Color::DarkGray));
                        f.render_widget(reply_bar, chunks[2]);
                    }

                    // Панель быстрых смайликов
                    if *show_emoji_bar {
                        let bar_text: String = QUICK_EMOJIS
                            .iter()
                            .enumerate()
                            .map(|(i, e)| format!("Alt+{} {}  ", i + 1, e))
                            .collect();
                        let emoji_box = Paragraph::new(bar_text)
                            .style(Style::default().fg(Color::Cyan))
                            .block(
                                Block::default()
                                    .borders(Borders::ALL)
                                    .title(" Быстрые смайлы (или вводите :), :D, <3, +1, :fire:) "),
                            );
                        f.render_widget(emoji_box, chunks[3]);
                    }

                    // Поле ввода сообщения
                    let input_box = Paragraph::new(input.text.as_str())
                        .style(Style::default().fg(Color::White))
                        .block(Block::default().borders(Borders::ALL).title(
                            " Сообщение (Ctrl+←/→ по словам | Ctrl+Backspace удалить слово | Enter отправить) ",
                        ));
                    f.render_widget(input_box, chunks[4]);
                    f.set_cursor_position((
                        chunks[4].x + input.visual_cursor_offset() + 1,
                        chunks[4].y + 1,
                    ));
                }
            }
        })?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                let alt = key.modifiers.contains(KeyModifiers::ALT);

                match &mut screen {
                    AppScreen::Menu { selected, error } => match key.code {
                        KeyCode::Esc => break,
                        KeyCode::Up | KeyCode::Down => {
                            *selected = if *selected == 0 { 1 } else { 0 };
                        }
                        KeyCode::Char('1') => {
                            if let Err(e) = start_server(port) {
                                *error = Some(e);
                            } else {
                                thread::sleep(Duration::from_millis(100));
                                let addr = format!("127.0.0.1:{}", port);
                                match connect_to_chat(&addr, &username) {
                                    Ok((stream, rx)) => {
                                        screen = AppScreen::Chat {
                                            target_addr: addr,
                                            stream,
                                            rx,
                                            messages: Vec::new(),
                                            input: TextInput::new(),
                                            selected_msg: None,
                                            reply_to: None,
                                            show_emoji_bar: false,
                                        };
                                    }
                                    Err(e) => *error = Some(e),
                                }
                            }
                        }
                        KeyCode::Char('2') => {
                            screen = AppScreen::Connect {
                                hosts: load_known_hosts(),
                                selected_host: None,
                                ip_input: TextInput::new(),
                                error: None,
                            };
                        }
                        KeyCode::Enter => {
                            if *selected == 0 {
                                if let Err(e) = start_server(port) {
                                    *error = Some(e);
                                } else {
                                    thread::sleep(Duration::from_millis(100));
                                    let addr = format!("127.0.0.1:{}", port);
                                    match connect_to_chat(&addr, &username) {
                                        Ok((stream, rx)) => {
                                            screen = AppScreen::Chat {
                                                target_addr: addr,
                                                stream,
                                                rx,
                                                messages: Vec::new(),
                                                input: TextInput::new(),
                                                selected_msg: None,
                                                reply_to: None,
                                                show_emoji_bar: false,
                                            };
                                        }
                                        Err(e) => *error = Some(e),
                                    }
                                }
                            } else {
                                screen = AppScreen::Connect {
                                    hosts: load_known_hosts(),
                                    selected_host: None,
                                    ip_input: TextInput::new(),
                                    error: None,
                                };
                            }
                        }
                        _ => {}
                    },

                    AppScreen::Connect {
                        hosts,
                        selected_host,
                        ip_input,
                        error,
                    } => match key.code {
                        KeyCode::Esc => {
                            screen = AppScreen::Menu {
                                selected: 1,
                                error: None,
                            };
                        }
                        KeyCode::Down => {
                            if !hosts.is_empty() {
                                *selected_host = match *selected_host {
                                    None => Some(0),
                                    Some(i) if i + 1 < hosts.len() => Some(i + 1),
                                    Some(i) => Some(i),
                                };
                            }
                        }
                        KeyCode::Up => {
                            *selected_host = match *selected_host {
                                Some(0) | None => None,
                                Some(i) => Some(i - 1),
                            };
                        }
                        KeyCode::Left if selected_host.is_none() => {
                            if ctrl {
                                ip_input.move_word_left();
                            } else {
                                ip_input.move_left();
                            }
                        }
                        KeyCode::Right if selected_host.is_none() => {
                            if ctrl {
                                ip_input.move_word_right();
                            } else {
                                ip_input.move_right();
                            }
                        }
                        KeyCode::Backspace if selected_host.is_none() => {
                            if ctrl {
                                ip_input.delete_word_left();
                            } else {
                                ip_input.backspace();
                            }
                        }
                        KeyCode::Delete if selected_host.is_none() => {
                            if ctrl {
                                ip_input.delete_word_right();
                            } else {
                                ip_input.delete();
                            }
                        }
                        KeyCode::Char(c) if !ctrl && !alt => {
                            *selected_host = None;
                            ip_input.insert_char(c);
                        }
                        KeyCode::Enter => {
                            let target_host = if let Some(idx) = *selected_host {
                                hosts.get(idx).cloned().unwrap_or_default()
                            } else {
                                ip_input.text.trim().to_string()
                            };

                            if !target_host.is_empty() {
                                let addr = format!("{}:{}", target_host, port);
                                match connect_to_chat(&addr, &username) {
                                    Ok((stream, rx)) => {
                                        save_known_host(&target_host);
                                        screen = AppScreen::Chat {
                                            target_addr: addr,
                                            stream,
                                            rx,
                                            messages: Vec::new(),
                                            input: TextInput::new(),
                                            selected_msg: None,
                                            reply_to: None,
                                            show_emoji_bar: false,
                                        };
                                    }
                                    Err(e) => *error = Some(e),
                                }
                            }
                        }
                        _ => {}
                    },

                    AppScreen::Chat {
                        stream,
                        messages,
                        input,
                        selected_msg,
                        reply_to,
                        show_emoji_bar,
                        ..
                    } => match key.code {
                        KeyCode::Esc => {
                            // Поэтапный Esc: сначала снимаем выделение, потом отменяем ответ, потом выходим
                            if selected_msg.is_some() {
                                *selected_msg = None;
                            } else if reply_to.is_some() {
                                *reply_to = None;
                            } else {
                                break;
                            }
                        }
                        // Выделение сообщений стрелками Вверх/Вниз
                        KeyCode::Up => {
                            if !messages.is_empty() {
                                *selected_msg = match *selected_msg {
                                    None => Some(messages.len() - 1),
                                    Some(0) => Some(0),
                                    Some(i) => Some(i - 1),
                                };
                            }
                        }
                        KeyCode::Down => {
                            if let Some(i) = *selected_msg {
                                if i + 1 < messages.len() {
                                    *selected_msg = Some(i + 1);
                                } else {
                                    *selected_msg = None; // Вернулись в самый низ
                                }
                            }
                        }
                        // Alt+R — ответить на выделенное (или последнее) сообщение
                        KeyCode::Char('r') | KeyCode::Char('R') | KeyCode::Char('к') | KeyCode::Char('К') if alt => {
                            let target_idx = selected_msg.or_else(|| {
                                if messages.is_empty() {
                                    None
                                } else {
                                    Some(messages.len() - 1)
                                }
                            });
                            if let Some(idx) = target_idx {
                                if let Some(msg) = messages.get(idx) {
                                    if msg.msg_type != "SYS" {
                                        *reply_to = Some(msg.clone());
                                        *selected_msg = None;
                                    }
                                }
                            }
                        }
                        // Ctrl+E — показать/скрыть панель быстрых смайликов
                        KeyCode::Char('e') | KeyCode::Char('E') | KeyCode::Char('у') | KeyCode::Char('У') if ctrl => {
                            *show_emoji_bar = !*show_emoji_bar;
                        }
                        // Alt+1..9 — вставка смайлика с панели
                        KeyCode::Char(d @ '1'..='9') if alt => {
                            let idx = (d as usize) - ('1' as usize);
                            if let Some(&emoji) = QUICK_EMOJIS.get(idx) {
                                input.insert_str(emoji);
                            }
                        }
                        // Навигация курсора в поле ввода (обычная и по словам через Ctrl)
                        KeyCode::Left => {
                            if ctrl {
                                input.move_word_left();
                            } else {
                                input.move_left();
                            }
                        }
                        KeyCode::Right => {
                            if ctrl {
                                input.move_word_right();
                            } else {
                                input.move_right();
                            }
                        }
                        KeyCode::Home => input.move_home(),
                        KeyCode::End => input.move_end(),
                        // Удаление символов и слов целиком (Ctrl+Backspace, Ctrl+Delete, Ctrl+W, Alt+Backspace)
                        KeyCode::Backspace => {
                            if ctrl || alt {
                                input.delete_word_left();
                            } else {
                                input.backspace();
                            }
                        }
                        KeyCode::Delete => {
                            if ctrl || alt {
                                input.delete_word_right();
                            } else {
                                input.delete();
                            }
                        }
                        KeyCode::Char('w') | KeyCode::Char('W') | KeyCode::Char('ц') | KeyCode::Char('Ц') if ctrl => {
                            input.delete_word_left();
                        }
                        KeyCode::Char('u') | KeyCode::Char('U') | KeyCode::Char('г') | KeyCode::Char('Г') if ctrl => {
                            input.clear();
                        }
                        // Ввод обычного текста (включая кириллицу и системную панель эмодзи Win + .)
                        KeyCode::Char(c) if !ctrl && !alt => {
                            input.insert_char(c);
                        }
                        KeyCode::Enter => {
                            if !input.text.trim().is_empty() {
                                let formatted_text = replace_emoticons(&input.text);
                                let pkt = Packet::new_msg(
                                    &username,
                                    &formatted_text,
                                    reply_to.as_ref(),
                                );
                                let _ = stream.write_all(pkt.serialize().as_bytes());
                                input.clear();
                                *reply_to = None;
                                *selected_msg = None;
                            }
                        }
                        _ => {}
                    },
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(())
}
