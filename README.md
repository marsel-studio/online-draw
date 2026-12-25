# Тайный Санта

GitHub Pages — интерфейс участников и организатора. API — Worker с общей D1-базой. Список, коды и результаты не хранятся в GitHub; настройка события выполняется на сервере. Каждый участник получает уникального получателя, никогда себя. Повторный запуск возвращает тот же результат. Серверный исходник и схема базы в backend/.

Backend upgrade: apply backend/0001_sealed_targets.sql to existing database; configure a unique 32-byte hex runtime secret SANTA_ENCRYPTION_KEY (never commit it). The server encrypts assignments with AES-256-GCM and uses a separate keyed uniqueness index. Preserve the production secret across deployments.
