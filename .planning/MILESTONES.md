# Milestones

## v1.0 Устойчивость протоколов к DPI (Shipped: 2026-12-11)

**Закрытие GSD:** `override_closeout` по решению владельца. Подтверждены 5 из 6 фаз и все 27 планов. Фаза 03 перенесена за пределы v1.0.

**Результаты**

- WSS-01 принят. Два независимых блока дали +100 п.п. при включённом стендовом правиле. Все бюджеты чистого пути на VDSina подтверждены. [Приёмка WSS](phases/02-ustoychivost-wss/02-VERIFICATION.md)
- QUICv2 прошёл стендовую проверку доставки и интеграции. Согласованный объём upstream Quinn проверен со штатным rustls. [Приёмка QUIC](phases/04-ustoychivost-quic/04-VERIFICATION.md) · [Интеграция](phases/05-integratsiya-quicv2/05-VERIFICATION.md) · [Quinn](phases/06-quicv2-v-upstream-quinn/06-VERIFICATION.md)

### Known Gaps

- AWG-01 перенесено. Обычный AWG дал 40/40 доставок, а полевой верификатор вернул `NO_DATA`. Условие возврата — воспроизводимый отказ доставки обычного AWG между двумя EasyTier. [Доказательства AWG](phases/03-ustoychivost-awg/03-VERIFICATION.md)
- FIELD-01, FIELD-02 и QUINN-07 ведутся отдельно. [Аудит закрытия](milestones/v1.0-MILESTONE-AUDIT.md)

[Архив дорожной карты](milestones/v1.0-ROADMAP.md) · [Архив требований](milestones/v1.0-REQUIREMENTS.md)

---
