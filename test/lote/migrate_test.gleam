import cigogne
import gleam/list
import lote/migrate

pub fn migrate_config_reads_migration_files_from_lote_priv_test() {
  let assert Ok(migrations) = cigogne.read_migrations(migrate.cigogne_config())
  let names = list.map(migrations, fn(m) { m.name })
  // First and most recent migrations are both found in priv/migrations
  assert list.contains(names, "create_posts")
  assert list.contains(names, "add_posts_via_attribution")
  assert list.length(migrations) >= 13
}

pub fn migrate_apply_all_is_a_no_op_on_an_up_to_date_database_test() {
  // The test database is fully migrated before `gleam test` runs (see CI),
  // so applying again must succeed without changing anything.
  assert migrate.apply_all() == Ok(Nil)
  assert migrate.apply_all() == Ok(Nil)
}
