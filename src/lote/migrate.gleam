//// Applies pending database migrations from `priv/migrations` without
//// needing the Gleam toolchain or `gleam.toml`, so it works from the
//// `erlang-shipment` in the production image:
////
////     /app/entrypoint.sh run migrate
////
//// (`gleam run -m cigogne` reads the application name from `gleam.toml` in
//// the working directory, which the shipment does not contain.)

import cigogne
import cigogne/config
import gleam/io

pub const application_name = "lote"

/// Cigogne configuration for this application: migrations are read from the
/// `lote` application's `priv/migrations` directory and the database URL from
/// the `DATABASE_URL` environment variable.
pub fn cigogne_config() -> config.Config {
  config.Config(
    ..config.default_config,
    database: config.EnvVarConfig,
    migrations: config.MigrationsConfig(
      ..config.default_migrations_config,
      application_name:,
    ),
  )
}

/// Apply every unapplied migration. Returns `Error(Nil)` after printing the
/// cause when anything fails.
pub fn apply_all() -> Result(Nil, Nil) {
  let outcome = case cigogne.create_engine(cigogne_config()) {
    Ok(engine) -> cigogne.apply_all(engine)
    Error(err) -> Error(err)
  }
  case outcome {
    Ok(Nil) -> {
      io.println("Migrations are up to date")
      Ok(Nil)
    }
    Error(err) -> {
      cigogne.print_error(err)
      Error(Nil)
    }
  }
}

/// Entry point for `entrypoint.sh run migrate`: exits with status 1 on failure.
pub fn main() -> Nil {
  case apply_all() {
    Ok(Nil) -> halt(0)
    Error(Nil) -> halt(1)
  }
}

@external(erlang, "erlang", "halt")
fn halt(status: Int) -> Nil
