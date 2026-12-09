//! Generate an Argon2id PHC hash without echoing the password or placing it in argv.

use argon2::{
    Argon2, PasswordHasher,
    password_hash::SaltString,
};
use rand_core::OsRng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let password = rpassword::prompt_password("New Nexus operator password: ")?;
    if password.len() < 12 {
        return Err("Use an operator password with at least 12 characters.".into());
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    println!("{hash}");
    Ok(())
}
