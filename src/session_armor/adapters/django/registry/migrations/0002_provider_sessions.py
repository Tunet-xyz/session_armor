from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("session_armor_registry", "0001_initial")]

    # Nullable, without a default: servers that still run the release before
    # this one can go on adding rows once it is applied.
    operations = [
        migrations.AddField(
            model_name="sessionentry",
            name="provider_subject",
            field=models.CharField(blank=True, max_length=128, null=True),
        ),
        migrations.AddField(
            model_name="sessionentry",
            name="provider_session",
            field=models.CharField(blank=True, max_length=128, null=True),
        ),
        migrations.AddField(
            model_name="sessionentry",
            name="provider_issued_at",
            field=models.FloatField(blank=True, null=True),
        ),
        migrations.AddIndex(
            model_name="sessionentry",
            index=models.Index(
                fields=["provider_subject"], name="session_armor_prov_subject_idx"
            ),
        ),
        migrations.AddIndex(
            model_name="sessionentry",
            index=models.Index(
                fields=["provider_session"], name="session_armor_prov_session_idx"
            ),
        ),
    ]
