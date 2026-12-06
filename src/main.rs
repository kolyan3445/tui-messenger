use std::env;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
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

/// Расширяемый протокол передачи сообщений
/// Формат: TYPE|SENDER|TARGET|STATUS|PAYLOAD\n
#[derive(Clone, Debug)]
struct Packet {
    msg_type: String,
    sender: String,
    target: String,
    status: String,
    payload: String,
}

impl Packet {
    fn new_msg(sender: &str, text: &str) -> Self {
        Self {
            msg_type: "MSG".to_string(),
            sender: sender.to_string(),
            target: "ALL".to_string(),
            status: "ONLINE".to_string(),
            payload: text.replace('\n', " "),
        }
    }

    fn new_sys(text: &str) -> Self {
        Self {
            msg_type: "SYS".to_string(),
            sender: "SYSTEM".to_string(),
            target: "ALL".to_string(),
            status: "-".to_string(),
            payload: text.replace('\n', " "),
        }
    }

    fn serialize(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}\n",
            self.msg_type, self.sender, self.target, self.status, self.payload
        )
    }

    fn deserialize(raw: &str) -> Option<Self> {
        let parts: Vec<&str> = raw.trim_end().splitn(5, '|').collect();
        if parts.len() < 5 {
            return None;
        }
        Some(Self {
            msg_type: parts[0].to_string(),
            sender: parts[1].to_string(),
            target: parts[2].to_string(),
            status: parts[3].to_string(),
            payload: parts[4].to_string(),
        })
    }
}

/// Состояния экрана приложения
enum AppScreen {
    Menu {
        selected: usize,
        error: Option<String>,
    },
    EnterIp {
        ip_input: String,
        error: Option<String>,
    },
    Chat {
        target_addr: String,
        stream: TcpStream,
        rx: Receiver<Packet>,
        messages: Vec<Packet>,
        input: String,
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

/// Подключение к серверу и инициализация сетевого потока чтения
fn connect_to_chat(
    addr: &str,
    username: &str,
) -> Result<(TcpStream, Receiver<Packet>), String> {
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

    let join_pkt = Packet::new_sys(&format!("{} вошел в чат", username));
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

    loop {
        // Если мы в чате — забираем новые пакеты из сети
        if let AppScreen::Chat {
            rx,
            messages,
            ..
        } = &mut screen
        {
            while let Ok(pkt) = rx.try_recv() {
                if pkt.target == "ALL" || pkt.target == username || pkt.sender == username {
                    messages.push(pkt);
                }
            }
        }

        // Отрисовка текущего экрана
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

                    let title = Paragraph::new(format!(" Добро пожаловать, {}! ", username))
                        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                        .alignment(Alignment::Center)
                        .block(Block::default().borders(Borders::ALL).title(" LAN Messenger "));
                    f.render_widget(title, chunks[0]);

                    let options = [
                        "1. Создать комнату (Запустить сервер и войти)",
                        "2. Подключиться к существующей комнате",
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

                AppScreen::EnterIp { ip_input, error } => {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(3),
                            Constraint::Length(3),
                            Constraint::Min(1),
                        ])
                        .split(area);

                    let info = Paragraph::new(
                        " Введите IP-адрес или сетевое имя ПК хоста (например: 192.168.1.50 или PC-IVAN)",
                    )
                    .style(Style::default().fg(Color::Cyan))
                    .block(Block::default().borders(Borders::ALL).title(" Подключение "));
                    f.render_widget(info, chunks[0]);

                    let input_box = Paragraph::new(ip_input.as_str())
                        .style(Style::default().fg(Color::White))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(" Адрес хоста (Enter - подключиться | Esc - назад) "),
                        );
                    f.render_widget(input_box, chunks[1]);
                    f.set_cursor_position((
                        chunks[1].x + ip_input.chars().count() as u16 + 1,
                        chunks[1].y + 1,
                    ));

                    if let Some(err) = error {
                        let err_box = Paragraph::new(err.as_str())
                            .style(Style::default().fg(Color::Red))
                            .block(Block::default().borders(Borders::ALL).title(" Ошибка "));
                        f.render_widget(err_box, chunks[2]);
                    }
                }

                AppScreen::Chat {
                    target_addr,
                    messages,
                    input,
                    ..
                } => {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(3),
                            Constraint::Min(1),
                            Constraint::Length(3),
                        ])
                        .split(area);

                    let header = Paragraph::new(format!(
                        " Пользователь: {} | Сервер: {} | Выход: Esc",
                        username, target_addr
                    ))
                    .style(Style::default().fg(Color::Cyan))
                    .block(Block::default().borders(Borders::ALL).title(" LAN Messenger "));
                    f.render_widget(header, chunks[0]);

                    let visible_height = chunks[1].height.saturating_sub(2) as usize;
                    let start_idx = messages.len().saturating_sub(visible_height);
                    let items: Vec<ListItem> = messages[start_idx..]
                        .iter()
                        .map(|m| {
                            if m.msg_type == "SYS" {
                                ListItem::new(Line::from(Span::styled(
                                    format!("* {}", m.payload),
                                    Style::default()
                                        .fg(Color::DarkGray)
                                        .add_modifier(Modifier::ITALIC),
                                )))
                            } else {
                                let sender_color = if m.sender == username {
                                    Color::Green
                                } else {
                                    Color::Yellow
                                };
                                ListItem::new(Line::from(vec![
                                    Span::styled(
                                        format!("[{}] ", m.sender),
                                        Style::default()
                                            .fg(sender_color)
                                            .add_modifier(Modifier::BOLD),
                                    ),
                                    Span::raw(&m.payload),
                                ]))
                            }
                        })
                        .collect();

                    let chat_box =
                        List::new(items).block(Block::default().borders(Borders::ALL).title(" Чат "));
                    f.render_widget(chat_box, chunks[1]);

                    let input_box = Paragraph::new(input.as_str())
                        .style(Style::default().fg(Color::White))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title(" Сообщение (Enter - отправить) "),
                        );
                    f.render_widget(input_box, chunks[2]);
                    f.set_cursor_position((
                        chunks[2].x + input.chars().count() as u16 + 1,
                        chunks[2].y + 1,
                    ));
                }
            }
        })?;

        // Обработка нажатий клавиш
        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                match &mut screen {
                    AppScreen::Menu { selected, error } => match key.code {
                        KeyCode::Esc => break,
                        KeyCode::Up | KeyCode::Down => {
                            *selected = if *selected == 0 { 1 } else { 0 };
                        }
                        KeyCode::Char('1') => {
                            *selected = 0;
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
                                            input: String::new(),
                                        };
                                    }
                                    Err(e) => *error = Some(e),
                                }
                            }
                        }
                        KeyCode::Char('2') => {
                            screen = AppScreen::EnterIp {
                                ip_input: String::new(),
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
                                                input: String::new(),
                                            };
                                        }
                                        Err(e) => *error = Some(e),
                                    }
                                }
                            } else {
                                screen = AppScreen::EnterIp {
                                    ip_input: String::new(),
                                    error: None,
                                };
                            }
                        }
                        _ => {}
                    },

                    AppScreen::EnterIp { ip_input, error } => match key.code {
                        KeyCode::Esc => {
                            screen = AppScreen::Menu {
                                selected: 1,
                                error: None,
                            };
                        }
                        KeyCode::Backspace => {
                            ip_input.pop();
                        }
                        KeyCode::Char(c) => {
                            ip_input.push(c);
                        }
                        KeyCode::Enter => {
                            let host = ip_input.trim();
                            if !host.is_empty() {
                                let addr = format!("{}:{}", host, port);
                                match connect_to_chat(&addr, &username) {
                                    Ok((stream, rx)) => {
                                        screen = AppScreen::Chat {
                                            target_addr: addr,
                                            stream,
                                            rx,
                                            messages: Vec::new(),
                                            input: String::new(),
                                        };
                                    }
                                    Err(e) => *error = Some(e),
                                }
                            }
                        }
                        _ => {}
                    },

                    AppScreen::Chat { stream, input, .. } => match key.code {
                        KeyCode::Esc => break,
                        KeyCode::Backspace => {
                            input.pop();
                        }
                        KeyCode::Char(c) => {
                            input.push(c);
                        }
                        KeyCode::Enter => {
                            if !input.trim().is_empty() {
                                let pkt = Packet::new_msg(&username, input);
                                let _ = stream.write_all(pkt.serialize().as_bytes());
                                input.clear();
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