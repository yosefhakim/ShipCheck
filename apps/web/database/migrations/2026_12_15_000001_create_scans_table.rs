use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scans", |table| {
            table.id();
            table.string("target");
            table.integer("score");
            table.integer("files_scanned");
            table.integer("findings_count");
            table.timestamps();
        })
        .await
}
