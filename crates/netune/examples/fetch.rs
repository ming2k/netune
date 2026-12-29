// SPDX-License-Identifier: MIT

//! Fetch one HTTP or HTTPS resource.
//!
//! ```text
//! cargo run -p netune --example fetch -- https://example.com/
//! ```
//!
//! The example keeps the library's error model: failures stay typed and are
//! printed through `Display`, never unwrapped into a panic.

use std::error::Error;
use std::io::Write;

use http::Method;
use netune::{Client, RequestHead, Target};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("fetch: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let url = std::env::args()
        .nth(1)
        .ok_or("usage: fetch http(s)://host[:port][/path]")?;
    let (target, path) = Target::from_url(&url)?;

    let client = Client::builder().build();
    let mut response = client
        .request(&target, RequestHead::new(Method::GET, path), None)
        .await?;
    let body = response.body.read_to_end().await?;

    eprintln!("status {}", response.head.status);
    std::io::stdout().write_all(&body)?;
    Ok(())
}
