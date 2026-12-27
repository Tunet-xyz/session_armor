from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies: list[tuple[str, str]] = []

    operations = [
        migrations.CreateModel(
            name="SessionEntry",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("subject", models.CharField(db_index=True, max_length=512)),
                ("session_identifier", models.CharField(max_length=128, unique=True)),
                ("established_at", models.FloatField()),
                ("last_seen_at", models.FloatField(db_index=True)),
                ("ip_hash", models.CharField(blank=True, default="", max_length=128)),
                ("client_label", models.CharField(blank=True, default="", max_length=200)),
            ],
            options={
                "verbose_name": "session record",
                "verbose_name_plural": "session records",
                "db_table": "session_armor_session",
            },
        ),
    ]
