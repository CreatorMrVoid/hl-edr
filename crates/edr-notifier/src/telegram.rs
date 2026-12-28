use serde_json::json;
use std::env;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Push-only Telegram Bot credentials loaded from systemd `LoadCredential` or env vars.
pub struct TelegramCredentials {
    token: String,
    chat_id: String,
}

impl TelegramCredentials {
    /// Loads credentials preferring systemd's `$CREDENTIALS_DIRECTORY` over environment variables.
    pub fn load() -> Result<Self, String> {
        let token = load_secret("telegram_bot_token", "TELEGRAM_BOT_TOKEN")?;
        let chat_id = load_secret("telegram_chat_id", "TELEGRAM_CHAT_ID")?;
        if token.is_empty() || chat_id.is_empty() {
            return Err("Telegram credentials must not be empty".to_string());
        }
        Ok(Self { token, chat_id })
    }
}

fn load_secret(cred_file: &str, env_var: &str) -> Result<String, String> {
    if let Ok(cred_dir) = env::var("CREDENTIALS_DIRECTORY") {
        let path = Path::new(&cred_dir).join(cred_file);
        if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read credential file {cred_file}: {e}"))?;
            return Ok(content.trim().to_string());
        }
    }
    env::var(env_var)
        .map(|v| v.trim().to_string())
        .map_err(|_| format!("missing credential: set {env_var} or systemd credential {cred_file}"))
}

/// Outbound-only Telegram Bot API client (`POST /sendMessage`).
/// Never polls `getUpdates`, never opens inbound sockets, and never logs the bot token.
pub struct TelegramClient {
    creds: Option<TelegramCredentials>,
    dry_run: bool,
    agent: ureq::Agent,
}

impl TelegramClient {
    pub fn new(creds: Option<TelegramCredentials>, dry_run: bool) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(10))
            .timeout_write(Duration::from_secs(5))
            .build();
        Self {
            creds,
            dry_run,
            agent,
        }
    }

    pub fn send_text(&self, text: &str) -> Result<(), String> {
        if self.dry_run {
            println!(
                "--- [DRY-RUN TELEGRAM MESSAGE] ---\n{text}\n----------------------------------"
            );
            return Ok(());
        }

        let creds = self
            .creds
            .as_ref()
            .ok_or_else(|| "Telegram credentials not configured".to_string())?;

        // Truncate defensively to stay well under Telegram's 4096-char message limit.
        let bounded: String = text.chars().take(3800).collect();
        let url = format!("https://api.telegram.org/bot{}/sendMessage", creds.token);

        let payload = json!({
            "chat_id": creds.chat_id,
            "text": bounded,
            "disable_web_page_preview": true
        });

        match self.agent.post(&url).send_json(payload) {
            Ok(resp) => {
                if (200..300).contains(&resp.status()) {
                    Ok(())
                } else {
                    Err(format!("Telegram API returned HTTP {}", resp.status()))
                }
            }
            Err(ureq::Error::Status(code, _)) => {
                // Intentionally never include URL/token in error output.
                Err(format!("Telegram API error HTTP {code}"))
            }
            Err(ureq::Error::Transport(t)) => {
                Err(format!("Telegram network transport error: {}", t.kind()))
            }
        }
    }
}
