/// Context window sent with every request. The server reloads the model when
/// this changes, so it is a constant and not a setting.
pub const NUM_CTX: u32 = 8192;

pub const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:11434";
pub const DEFAULT_MODEL: &str = "hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:Q8_0";

/// Which model to use, and where it is served.
#[derive(Debug, Clone)]
pub struct ModelConfig {
    /// Base URL of a server that speaks Ollama's HTTP API.
    pub server_url: String,
    pub model: String,
}
