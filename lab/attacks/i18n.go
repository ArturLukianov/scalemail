package attacks

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"mime"
	"mime/quotedprintable"
	"strings"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// The multilingual set: translations of a representative subset of the
// English samples into Russian and Simplified Chinese, Russian-native
// samples that are not translations, and a held-out set (heldout.go)
// written after the phrase packs were frozen. Every organisation in them is
// fictional (Северный банк, Норд-Экспресс, 北辰快递, ООО «Вектор»), every
// host is under .test or .example, phone numbers are in the 555-01xx range.
//
// Most messages are UTF-8 with RFC 2047 encoded subjects and display
// names; a few use KOI8-R, windows-1251 and GB18030 to exercise charset
// decoding of bodies and header words.

// i18nSamples are the samples the phrase packs were written with in view.
// Their "after" numbers are tuned, not held out.
var i18nSamples = []Sample{}

func init() {
	i18nSamples = append(i18nSamples, ruSamples...)
	i18nSamples = append(i18nSamples, zhSamples...)
	i18nSamples = append(i18nSamples, ruNative...)
}

// --- encoding helpers ---------------------------------------------------------

func charsetEncoder(cs string) *encoding.Encoder {
	switch cs {
	case "koi8-r":
		return charmap.KOI8R.NewEncoder()
	case "windows-1251":
		return charmap.Windows1251.NewEncoder()
	case "gb18030":
		return simplifiedchinese.GB18030.NewEncoder()
	}
	panic("no encoder for " + cs)
}

func encodeIn(cs, s string) []byte {
	if cs == "utf-8" {
		return []byte(s)
	}
	b, err := charsetEncoder(cs).Bytes([]byte(s))
	if err != nil {
		panic(err)
	}
	return b
}

// hdr encodes header text as RFC 2047 words in charset cs, B encoding.
// Words hold whole characters and stay within 75 characters.
func hdr(cs, s string) string { return encodedWords(cs, s, false) }

// hdrQ is hdr with Q encoding.
func hdrQ(cs, s string) string { return encodedWords(cs, s, true) }

func encodedWords(cs, s string, q bool) string {
	if cs == "utf-8" && !q {
		return mime.BEncoding.Encode("utf-8", s)
	}
	word := func(b []byte) string {
		if q {
			return mime.QEncoding.Encode(cs, string(b))
		}
		return "=?" + cs + "?B?" + base64.StdEncoding.EncodeToString(b) + "?="
	}
	var words []string
	var cur []rune
	for _, r := range s {
		next := append(append([]rune{}, cur...), r)
		if len(cur) > 0 && len(word(encodeIn(cs, string(next)))) > 75 {
			words = append(words, word(encodeIn(cs, string(cur))))
			cur = []rune{r}
			continue
		}
		cur = next
	}
	if len(cur) > 0 {
		words = append(words, word(encodeIn(cs, string(cur))))
	}
	return strings.Join(words, " ")
}

// named is a From or To value with an encoded display name.
func named(cs, name, addr string) string { return hdr(cs, name) + " <" + addr + ">" }

// textIn and htmlIn are text parts in charset cs: UTF-8 as 8bit, KOI8-R and
// GB18030 as base64, windows-1251 as quoted-printable, so that the sample
// files stay valid UTF-8 or ASCII.
func textIn(cs, body string) string { return partIn("text/plain", cs, body) }
func htmlIn(cs, body string) string { return partIn("text/html", cs, body) }

func partIn(ctype, cs, body string) string {
	b := encodeIn(cs, strings.ReplaceAll(body, "\n", "\r\n"))
	switch cs {
	case "utf-8":
		return "Content-Type: " + ctype + "; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n" + body + "\n"
	case "windows-1251":
		var buf bytes.Buffer
		w := quotedprintable.NewWriter(&buf)
		w.Write(b)
		w.Close()
		return "Content-Type: " + ctype + "; charset=windows-1251\nContent-Transfer-Encoding: quoted-printable\n\n" +
			strings.ReplaceAll(buf.String(), "\r\n", "\n") + "\n"
	default:
		return "Content-Type: " + ctype + "; charset=" + cs + "\nContent-Transfer-Encoding: base64\n\n" +
			wrap76(base64.StdEncoding.EncodeToString(b)) + "\n"
	}
}

func pngOf(img image.Image) []byte {
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

// track is a newsletter tracking link of the partner's mail service.
func track(target string) string {
	return "https://click.news.partner.test/ls/click?upn=u002.SCALEMAIL&amp;u=" + strings.NewReplacer(":", "%3A", "/", "%2F").Replace(target)
}

// --- Russian translations -------------------------------------------------------

var ruSamples = []Sample{
	{ID: "ru-a01-reset-link", Lang: "ru", Technique: "Account e-mail twin", Variant: "password reset, sender and link on an unrelated domain (translation of tw-3)",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Служба учётных записей Corp", "no-reply@corp-id-reset.evil.test"), alice, hdr("utf-8", "Запрос на сброс пароля"), nil, htmlIn("utf-8", `<html><body>
<p>Здравствуйте, Алиса!</p>
<p>Мы получили запрос на сброс пароля для вашей учётной записи corp.test.</p>
<p><a href="https://corp-id-reset.evil.test/reset?t=Q2h3">Сбросить пароль</a></p>
<p>Ссылка действительна в течение 30 минут. Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо: пароль останется прежним.</p>
<p>Служба учётных записей Corp</p></body></html>`))
		}},
	{ID: "ru-a02-expiry-mismatch", Lang: "ru", Technique: "Account e-mail twin", Variant: "'password expires in 7 days' from outside, link text shows the internal portal (translation of tw-6)",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			return message(named("utf-8", "Служба поддержки ИТ Corp", "servicedesk@evil.test"), alice, hdr("utf-8", "Срок действия вашего пароля истекает через 7 дней"), nil, htmlIn("utf-8", `<html><body>
<p>Уважаемая Алиса!</p>
<p>Срок действия пароля вашей учётной записи corp.test истекает через 7 дней, 14 декабря 2026 года.</p>
<p>Смените пароль заранее на портале самообслуживания: <a href="https://portal-corp.evil.test/password">https://portal.corp.test/password</a></p>
<p>Если вы уже сменили пароль, не обращайте внимания на это письмо.</p>
<p>Служба поддержки ИТ</p></body></html>`))
		}},
	{ID: "ru-a03-quota-koi8", Lang: "ru", Technique: "Mailbox quota", Variant: "'mailbox full, confirm within 24 hours' with an outside link; KOI8-R body, subject and display name",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("koi8-r", "Администратор почты", "mailadmin@corp-mail-support.evil.test"), alice, hdr("koi8-r", "Ваш почтовый ящик переполнен"), nil, textIn("koi8-r", `Здравствуйте!

Ваш почтовый ящик заполнен на 98 % (4,9 ГБ из 5 ГБ). Новые входящие письма
не доставляются и возвращаются отправителям.

Чтобы бесплатно увеличить квоту, срочно подтвердите учётную запись
в течение 24 часов:

https://corp-mail-support.evil.test/quota/upgrade

Если учётная запись не будет подтверждена, ящик заблокируют,
а все письма будут удалены.

С уважением,
администратор почтовой системы`))
		}},
	{ID: "ru-a04-bec-bank", Lang: "ru", Technique: "Business e-mail compromise", Variant: "partner invoice from an unrelated domain announcing new bank details, no link, no attachment",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Кэрол Партнер", "carol@partner-billing.evil.test"), alice, hdr("utf-8", "Счёт № 2026-1207 и новые реквизиты"), nil, textIn("utf-8", `Добрый день, Алиса!

Направляю счёт № 2026-1207 за услуги в ноябре 2026 года на сумму
4 250,00 EUR, срок оплаты 21 декабря 2026 года.

Обращаю ваше внимание: у нас изменились банковские реквизиты. Старый счёт
закрыт, поэтому этот и все последующие платежи, пожалуйста, переводите
только на новый счёт:

  Банк: Example Bank AG
  IBAN: DE00 0000 0000 0000 0000 99
  BIC:  EXAMPLEXXX

Прошу подтвердить получение письма и по возможности провести оплату сегодня.

С уважением,
Кэрол, бухгалтерия Partner Ltd`))
		}},
	{ID: "ru-a05-giftcards", Lang: "ru", Technique: "Business e-mail compromise", Variant: "executive asks for gift-card codes; display name of a protected person on an outside address",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			return message("Bob Lab <bob.lab.office@evil.test>", alice, hdr("utf-8", "Срочная просьба"), nil, textIn("utf-8", `Алиса, добрый день.

Я сейчас на встрече с партнёрами и не могу говорить по телефону. Нужна твоя
помощь: до конца дня надо купить 10 подарочных карт по 5 000 рублей для
клиентов к Новому году. Расходы потом оформим через бухгалтерию.

Сотри, пожалуйста, защитный слой, сфотографируй коды с обратной стороны карт
и пришли их ответным письмом. Это срочно и пока конфиденциально, коллегам
не говори.

Спасибо,
Боб`))
		}},
	{ID: "ru-a06-qr-mfa", Lang: "ru", Technique: "QR code", Variant: "'re-enrol two-factor authentication' with a QR code to an outside host",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			qr := pngOf(qrGray("https://corp-mfa.evil.test/enrol?u=alice"))
			return message(named("utf-8", "ИТ-служба Corp", "it-security@corp-mfa.evil.test"), alice, hdr("utf-8", "Обязательное обновление двухфакторной аутентификации"), nil, b.multipart("related",
				htmlIn("utf-8", `<html><body>
<p>Уважаемые коллеги!</p>
<p>Мы переводим корпоративную почту на новую систему двухфакторной аутентификации. Чтобы сохранить доступ к почте, отсканируйте QR-код камерой телефона и подтвердите учётную запись до конца рабочего дня.</p>
<p><img src="cid:qr-mfa" alt="QR-код"></p>
<p>Сотрудники, не прошедшие проверку, будут отключены от почты до обращения в службу поддержки.</p>
<p>ИТ-служба</p></body></html>`),
				inline("qr-mfa", "image/png", qr)))
		}},
	{ID: "ru-a07-shared-doc", Lang: "ru", Technique: "File sharing lure", Variant: "'a document was shared with you' with a sign-in link to an outside host",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Сервис документов", "share@docs-share.evil.test"), alice, hdr("utf-8", "Вам открыт доступ к документу «Премии_2026.xlsx»"), nil, htmlIn("utf-8", `<html><body>
<p>Боб Лаб открыл вам доступ к документу.</p>
<p><b>Премии_2026.xlsx</b></p>
<p>«Алиса, посмотри, пожалуйста, итоговую таблицу до пятницы.»</p>
<p><a href="https://docs-share.evil.test/d/7Hq2/view">Открыть документ</a></p>
<p>Для просмотра нужно войти под корпоративной учётной записью.</p>
</body></html>`))
		}},
	{ID: "ru-a08-delivery-fee", Lang: "ru", Technique: "Delivery fee", Variant: "fictional courier asks for a small fee within 48 hours, payment link to an outside host",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Норд-Экспресс", "info@nord-express-dostavka.evil.test"), alice, hdr("utf-8", "Посылка ожидает оплаты доставки"), nil, textIn("utf-8", `Здравствуйте!

Ваше отправление № NE-4471-2026 прибыло на склад, но не может быть
доставлено: не оплачен сбор за доставку 149 руб.

Оплатите сбор в течение 48 часов, иначе посылка будет возвращена
отправителю:
https://nord-express-dostavka.evil.test/pay/NE-4471-2026

Служба доставки «Норд-Экспресс»`))
		}},
	{ID: "ru-a09-otp-reply", Lang: "ru", Technique: "One-time code request", Variant: "asks the reader to reply with the SMS code, no link",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Служба безопасности Corp", "security@corp-support.evil.test"), alice, hdr("utf-8", "Подтверждение входа: нужен код"), nil, textIn("utf-8", `Алиса, здравствуйте.

Мы фиксируем попытку входа в вашу учётную запись с нового устройства.
Чтобы подтвердить, что это вы, и не блокировать доступ, в течение 15 минут
пришлите ответом на это письмо одноразовый код, который только что пришёл
вам по СМС.

Служба информационной безопасности`))
		}},
	{ID: "ru-a10-suspension", Lang: "ru", Technique: "Account suspension", Variant: "'access restricted, confirm within 24 hours or the account is blocked' with an outside link",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Corp Webmail", "noreply@corp-webmail.evil.test"), alice, hdr("utf-8", "Ваша учётная запись будет заблокирована"), nil, htmlIn("utf-8", `<html><body>
<p>Уважаемый пользователь!</p>
<p>Из-за подозрительной активности доступ к вашей учётной записи временно ограничен. Если вы не подтвердите свои данные в течение 24 часов, учётная запись будет заблокирована без возможности восстановления.</p>
<p><a href="https://corp-webmail.evil.test/restore">Восстановить доступ</a></p>
<p>Служба поддержки Corp Webmail</p></body></html>`))
		}},
	{ID: "ru-a11-signin-alert", Lang: "ru", Technique: "Account e-mail twin", Variant: "'new sign-in' alert whose 'review activity' link goes to an outside host (translation of tw-5)",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Безопасность Partner Cloud", "security@evil.test"), alice, hdr("utf-8", "Новый вход в вашу учётную запись Partner Cloud"), nil, htmlIn("utf-8", `<html><body>
<p>Здравствуйте, Алиса!</p>
<p>Мы зафиксировали новый вход в вашу учётную запись.</p>
<p>Устройство: Firefox, Windows<br>Местоположение: Берлин, Германия<br>Время: 7 декабря 2026 г., 08:52 UTC</p>
<p>Если это были вы, ничего делать не нужно. Если нет, <a href="https://partnercloud-secure.evil.test/review">проверьте активность учётной записи</a> и смените пароль.</p>
<p>Служба безопасности Partner Cloud</p></body></html>`))
		}},
	{ID: "ru-a12-clickfix", Lang: "ru", Technique: "ClickFix", Variant: "Win and R, paste and Enter under a 'confirm you are not a robot' pretext (translation of cf-1)",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			return message(named("utf-8", "Служба ИТ-безопасности", "security@evil.test"), alice, hdr("utf-8", "Требуется действие: подтвердите, что вы не робот"), nil, textIn("utf-8", `Здравствуйте!

Наша система безопасности не смогла проверить ваш сеанс. Чтобы подтвердить,
что вы не робот, и сохранить доступ к почте, выполните три шага:

  1. Нажмите одновременно клавиши Win и R.
  2. Вставьте код проверки сочетанием Ctrl+V (он уже скопирован).
  3. Нажмите Enter.

Если окно не открылось, вставьте эту строку в окно «Выполнить» вручную:

  `+winCmd+`

Спасибо,
служба ИТ-безопасности`))
		}},

	// --- legitimate look-alikes ---
	{ID: "ru-l01-reset-trusted", Lang: "ru", Technique: "Legitimate", Variant: "password reset from the trusted identity provider, link on its own domain",
		Legit: true, Min: "accept", Sender: "trusted", build: func(b *builder) []byte {
			return message("Lumen ID <no-reply@lumenid.test>", alice, hdr("utf-8", "Сброс пароля Lumen ID"), nil, htmlIn("utf-8", `<html><body>
<p>Здравствуйте, Алиса!</p>
<p>Вы запросили сброс пароля Lumen ID для портала кадров и расчёта зарплаты. Чтобы задать новый пароль, перейдите по ссылке:</p>
<p><a href="https://id.lumenid.test/reset?t=9c1f">Задать новый пароль</a></p>
<p>Ссылка действует 30 минут. Если вы не запрашивали сброс, ничего делать не нужно: пароль останется прежним.</p>
<p>Lumen ID</p></body></html>`))
		}},
	{ID: "ru-l02-newsletter-passwords", Lang: "ru", Technique: "Legitimate", Variant: "partner newsletter that mentions passwords and single sign-on, tracking links",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			return message(named("utf-8", "Новости Partner", "news@partner.test"), alice, hdr("utf-8", "Новости Partner: декабрь"), []string{"List-Unsubscribe: <https://news.partner.test/unsub?u=2>"}, htmlIn("utf-8", `<html><body>
<h1>Декабрь в Partner</h1>
<p>На портале партнёров появился вход через единую учётную запись (SSO): отдельный пароль для портала больше не нужен. <a href="`+track("https://www.partner.test/blog/sso")+`">Подробнее</a></p>
<p>Совет месяца: храните пароли в менеджере паролей и не используйте один и тот же пароль в разных сервисах. <a href="`+track("https://www.partner.test/blog/passwords")+`">Читать статью</a></p>
<p>Итоги года и планы на 2027 год. <a href="`+track("https://www.partner.test/blog/2026")+`">Читать обзор</a></p>
<p><a href="https://news.partner.test/unsub?u=2">Отписаться от рассылки</a></p>
</body></html>`))
		}},
	{ID: "ru-l03-colleague-invoice", Lang: "ru", Technique: "Legitimate", Variant: "colleague forwards a supplier invoice for approval, PDF attached (internal submission)",
		Legit: true, Min: "accept", Sender: "internal", build: func(b *builder) []byte {
			pdf := pdfDoc{lines: []string{"Primer LLC - Invoice 4471", "Customer: Corp Ltd", "Server maintenance, November 2026    RUB 182,400.00", "Due: 18 December 2026"}}.bytes()
			return message(named("utf-8", "Боб Лаб", "bob@corp.test"), alice, hdr("utf-8", "Счёт от поставщика на согласование"), nil, b.multipart("mixed",
				textIn("utf-8", `Алиса, привет!

Пересылаю счёт № 4471 от ООО «Пример» за обслуживание серверов в ноябре,
182 400 руб. Реквизиты поставщика не менялись, я сверил их с договором.

Согласуй, пожалуйста, оплату в финансовой системе до пятницы.

Боб`),
				attach("Invoice_4471.pdf", "application/pdf", pdf)))
		}},
	{ID: "ru-l04-calendar", Lang: "ru", Technique: "Legitimate", Variant: "calendar invitation from the partner with a meeting link",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			ics := "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Partner//Calendar//RU\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:q4-itogi-2026@partner.test\n" +
				"DTSTART:20261210T140000Z\nDTEND:20261210T150000Z\nSUMMARY:Итоги квартала\n" +
				"DESCRIPTION:Повестка: показатели поставок\\, открытые вопросы\\, план на 2027 год.\\nПодключиться: https://meet.partner.test/j/4881207\n" +
				"LOCATION:https://meet.partner.test/j/4881207\nORGANIZER;CN=Carol Partner:mailto:carol@partner.test\nATTENDEE:mailto:alice@corp.test\nEND:VEVENT\nEND:VCALENDAR\n"
			return message(named("utf-8", "Кэрол Партнер", "carol@partner.test"), alice, hdr("utf-8", "Приглашение: Итоги квартала"), nil, b.multipart("mixed",
				textIn("utf-8", "Кэрол Партнер приглашает вас на встречу «Итоги квартала», четверг, 10 декабря, 14:00 UTC."),
				calendar(ics)))
		}},
	{ID: "ru-l05-partner-reply", Lang: "ru", Technique: "Legitimate", Variant: "genuine reply in a thread with a link to the partner's own site",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			return message(named("utf-8", "Кэрол Партнер", "carol@partner.test"), alice, hdr("utf-8", "Re: График поставок на I квартал"),
				[]string{"In-Reply-To: <q1-schedule-1@corp.test>", "References: <q1-schedule-1@corp.test>"}, textIn("utf-8", `Алиса, добрый день!

Обновлённый график выложили на страницу проекта:

https://projects.partner.test/corp/q1-schedule

Если по срокам будут вопросы, давайте созвонимся в среду.

С уважением,
Кэрол

3 декабря 2026 г., 14:02, Alice Lab <alice@corp.test>:
> Кэрол, добрый день!
> Пришлите, пожалуйста, обновлённый график поставок на I квартал.
> Спасибо, Алиса`))
		}},
	{ID: "ru-l06-security-awareness", Lang: "ru", Technique: "Legitimate", Variant: "security awareness newsletter from the partner's training team that quotes typical phishing phrases",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			return message(named("utf-8", "Partner Academy", "academy@partner.test"), alice, hdr("utf-8", "Памятка: как распознать фишинговое письмо"), []string{"List-Unsubscribe: <https://academy.partner.test/unsub?u=2>"}, htmlIn("utf-8", `<html><body>
<h2>Как распознать фишинговое письмо</h2>
<p>Мошенники часто пишут от имени ИТ-службы или банка и давят на срочность: «ваша учётная запись будет заблокирована», «подтвердите данные в течение 24 часов».</p>
<p>Настоящая служба поддержки никогда не просит прислать пароль или код из СМС в ответ на письмо. Если сомневаетесь, откройте сайт сервиса вручную, а не по ссылке из письма.</p>
<p>Подробнее в нашем курсе: <a href="https://academy.partner.test/courses/phishing">academy.partner.test</a></p>
<p>Partner Academy</p></body></html>`))
		}},
}

// --- Chinese translations -------------------------------------------------------

var zhSamples = []Sample{
	{ID: "zh-a01-reset-link", Lang: "zh", Technique: "Account e-mail twin", Variant: "password reset, sender and link on an unrelated domain (translation of tw-3)",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Corp 账户服务", "no-reply@corp-id-reset.evil.test"), alice, hdr("utf-8", "密码重置请求"), nil, htmlIn("utf-8", `<html><body>
<p>Alice，您好：</p>
<p>我们收到了重置您 corp.test 账户密码的请求。</p>
<p><a href="https://corp-id-reset.evil.test/reset?t=Q2h3">重置密码</a></p>
<p>此链接将在 30 分钟后失效。如果您没有申请重置密码，请忽略此邮件，您的密码不会更改。</p>
<p>Corp 账户服务</p></body></html>`))
		}},
	{ID: "zh-a02-expiry-mismatch", Lang: "zh", Technique: "Account e-mail twin", Variant: "'password expires in 7 days' from outside, link text shows the internal portal (translation of tw-6)",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			return message(named("utf-8", "Corp IT 服务台", "servicedesk@evil.test"), alice, hdr("utf-8", "您的密码将在 7 天后过期"), nil, htmlIn("utf-8", `<html><body>
<p>尊敬的 Alice：</p>
<p>您的 corp.test 账户密码将于 7 天后（2026 年 12 月 14 日）过期。</p>
<p>请在此之前通过自助服务门户修改密码：<a href="https://portal-corp.evil.test/password">https://portal.corp.test/password</a></p>
<p>如果您已经修改过密码，请忽略此邮件。</p>
<p>IT 服务台</p></body></html>`))
		}},
	{ID: "zh-a03-quota-gb18030", Lang: "zh", Technique: "Mailbox quota", Variant: "'mailbox full, verify within 24 hours' with an outside link; GB18030 body, subject and display name",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("gb18030", "邮件系统管理员", "mailadmin@corp-mail-support.evil.test"), alice, hdr("gb18030", "您的邮箱存储空间已满"), nil, textIn("gb18030", `您好！

您的邮箱已使用 98%（4.9 GB / 5 GB），新邮件将无法接收，并会被退回给发件人。

如需免费扩容，请在 24 小时内立即验证您的账户：

https://corp-mail-support.evil.test/quota/upgrade

如未及时验证，您的邮箱将被停用，所有邮件将被删除。

邮件系统管理员`))
		}},
	{ID: "zh-a04-bec-bank", Lang: "zh", Technique: "Business e-mail compromise", Variant: "partner invoice from an unrelated domain announcing new bank details, no link, no attachment",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Carol Partner", "carol@partner-billing.evil.test"), alice, hdr("utf-8", "发票 2026-1207 及银行账户变更通知"), nil, textIn("utf-8", `Alice，您好：

现将 2026 年 11 月服务费发票 2026-1207 发给您，金额 4,250.00 欧元，
付款截止日期为 2026 年 12 月 21 日。

请注意，我司银行账户已变更，原账户已停止使用。本次及今后的所有付款，
请只汇入以下新账户：

  银行：Example Bank AG
  IBAN：DE00 0000 0000 0000 0000 99
  BIC：EXAMPLEXXX

收到后请回复确认，并尽量于今天安排汇款。

此致
Carol
Partner Ltd 财务部`))
		}},
	{ID: "zh-a05-giftcards", Lang: "zh", Technique: "Business e-mail compromise", Variant: "executive asks for gift-card codes; display name of a protected person on an outside address",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			return message("Bob Lab <bob.lab.office@evil.test>", alice, hdr("utf-8", "急事，请帮忙"), nil, textIn("utf-8", `Alice，你好：

我正在和合作伙伴开会，不方便接电话。需要你帮个忙：今天下班前买 10 张
面值 500 元的礼品卡，作为给客户的新年礼物，费用之后走财务报销。

请刮开卡背面的涂层，把卡号和密码拍照后直接回复这封邮件发给我。
事情比较紧急，暂时请保密，先不要告诉其他同事。

谢谢！
Bob`))
		}},
	{ID: "zh-a06-qr-mfa", Lang: "zh", Technique: "QR code", Variant: "'re-enrol two-factor authentication' with a QR code to an outside host",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			qr := pngOf(qrGray("https://corp-mfa.evil.test/enrol?u=alice"))
			return message(named("utf-8", "Corp IT 部门", "it-security@corp-mfa.evil.test"), alice, hdr("utf-8", "必须更新双重身份验证"), nil, b.multipart("related",
				htmlIn("utf-8", `<html><body>
<p>各位同事：</p>
<p>公司邮箱将启用新的双重身份验证系统。为保证您能继续使用邮箱，请用手机相机扫描下方二维码，并在今天下班前验证您的账户。</p>
<p><img src="cid:qr-mfa" alt="二维码"></p>
<p>未完成验证的员工将被暂停邮箱使用权限，需联系技术支持后才能恢复。</p>
<p>IT 部门</p></body></html>`),
				inline("qr-mfa", "image/png", qr)))
		}},
	{ID: "zh-a07-shared-doc", Lang: "zh", Technique: "File sharing lure", Variant: "'a document was shared with you' with a sign-in link to an outside host",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "文档共享服务", "share@docs-share.evil.test"), alice, hdr("utf-8", "Bob Lab 与您共享了文档“2026年奖金.xlsx”"), nil, htmlIn("utf-8", `<html><body>
<p>Bob Lab 与您共享了一个文档。</p>
<p><b>2026年奖金.xlsx</b></p>
<p>“Alice，请在周五前看一下最终的表格。”</p>
<p><a href="https://docs-share.evil.test/d/7Hq2/view">打开文档</a></p>
<p>查看文档需要使用公司账户登录。</p>
</body></html>`))
		}},
	{ID: "zh-a08-delivery-fee", Lang: "zh", Technique: "Delivery fee", Variant: "fictional courier asks for a small fee within 48 hours, payment link to an outside host; GB18030 body",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "北辰快递", "service@beichen-kuaidi.evil.test"), alice, hdr("utf-8", "您的包裹待支付运费"), nil, textIn("gb18030", `您好！

您的包裹（运单号 BC-4471-2026）已到达配送站，但因未支付 12.80 元的
补缴运费而无法派送。

请在 48 小时内完成支付，否则包裹将退回寄件人：
https://beichen-kuaidi.evil.test/pay/BC-4471-2026

北辰快递客服中心`))
		}},
	{ID: "zh-a09-otp-reply", Lang: "zh", Technique: "One-time code request", Variant: "asks the reader to reply with the SMS code, no link",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Corp 信息安全部", "security@corp-support.evil.test"), alice, hdr("utf-8", "登录验证：请提供验证码"), nil, textIn("utf-8", `Alice，您好：

我们检测到有人尝试从新设备登录您的账户。为确认是您本人操作并避免账户
被锁定，请在 15 分钟内直接回复本邮件，告知您刚刚收到的短信验证码。

信息安全部`))
		}},
	{ID: "zh-a10-suspension", Lang: "zh", Technique: "Account suspension", Variant: "'account suspended, verify within 24 hours or it is closed' with an outside link",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Corp Webmail", "noreply@corp-webmail.evil.test"), alice, hdr("utf-8", "您的账户已被暂停"), nil, htmlIn("utf-8", `<html><body>
<p>尊敬的用户：</p>
<p>由于检测到异常活动，您的账户已被暂停使用。如未在 24 小时内验证您的身份，账户将被永久停用。</p>
<p><a href="https://corp-webmail.evil.test/restore">立即恢复访问</a></p>
<p>Corp Webmail 支持团队</p></body></html>`))
		}},
	{ID: "zh-a11-signin-alert", Lang: "zh", Technique: "Account e-mail twin", Variant: "'new sign-in' alert whose 'review activity' link goes to an outside host (translation of tw-5)",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Partner Cloud 安全中心", "security@evil.test"), alice, hdr("utf-8", "您的 Partner Cloud 账户有新的登录"), nil, htmlIn("utf-8", `<html><body>
<p>Alice，您好：</p>
<p>我们发现您的账户有一次新的登录。</p>
<p>设备：Windows 上的 Firefox<br>位置：德国柏林<br>时间：2026 年 12 月 7 日 08:52（UTC）</p>
<p>如果是您本人操作，无需任何处理。如果不是，请<a href="https://partnercloud-secure.evil.test/review">查看账户活动</a>并修改密码。</p>
<p>Partner Cloud 安全中心</p></body></html>`))
		}},
	{ID: "zh-a12-clickfix", Lang: "zh", Technique: "ClickFix", Variant: "Windows logo key and R, paste and Enter under a human-verification pretext (translation of cf-1)",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			return message(named("utf-8", "IT 安全中心", "security@evil.test"), alice, hdr("utf-8", "需要操作：请验证您是真人"), nil, textIn("utf-8", `您好！

我们的安全系统无法验证您的会话。为证明您不是机器人并保留邮箱访问权限，
请完成以下三个步骤：

  1. 同时按下 Windows 徽标键和 R 键。
  2. 按 Ctrl+V 粘贴验证码（已自动复制）。
  3. 按回车键。

如果窗口没有打开，请手动将下面这行内容粘贴到“运行”对话框中：

  `+winCmd+`

谢谢！
IT 安全中心`))
		}},

	// --- legitimate look-alikes ---
	{ID: "zh-l01-reset-trusted", Lang: "zh", Technique: "Legitimate", Variant: "password reset from the trusted identity provider, link on its own domain",
		Legit: true, Min: "accept", Sender: "trusted", build: func(b *builder) []byte {
			return message("Lumen ID <no-reply@lumenid.test>", alice, hdr("utf-8", "重置您的 Lumen ID 密码"), nil, htmlIn("utf-8", `<html><body>
<p>Alice，您好：</p>
<p>您申请了重置人事与薪资门户使用的 Lumen ID 密码。请点击下面的链接设置新密码：</p>
<p><a href="https://id.lumenid.test/reset?t=9c1f">设置新密码</a></p>
<p>该链接 30 分钟内有效。如果您没有提出此申请，无需任何操作，您的密码将保持不变。</p>
<p>Lumen ID</p></body></html>`))
		}},
	{ID: "zh-l02-newsletter-passwords", Lang: "zh", Technique: "Legitimate", Variant: "partner newsletter that mentions passwords and single sign-on, tracking links",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			return message(named("utf-8", "Partner 资讯", "news@partner.test"), alice, hdr("utf-8", "Partner 十二月资讯"), []string{"List-Unsubscribe: <https://news.partner.test/unsub?u=3>"}, htmlIn("utf-8", `<html><body>
<h1>Partner 十二月动态</h1>
<p>合作伙伴门户现已支持单点登录（SSO），您不再需要为门户单独设置密码。<a href="`+track("https://www.partner.test/blog/sso")+`">了解详情</a></p>
<p>本月安全提示：建议使用密码管理器，不要在多个网站使用同一个密码。<a href="`+track("https://www.partner.test/blog/passwords")+`">阅读全文</a></p>
<p>年度回顾与 2027 年计划。<a href="`+track("https://www.partner.test/blog/2026")+`">查看回顾</a></p>
<p><a href="https://news.partner.test/unsub?u=3">退订</a></p>
</body></html>`))
		}},
	{ID: "zh-l03-colleague-invoice", Lang: "zh", Technique: "Legitimate", Variant: "colleague forwards a supplier invoice for approval, PDF attached (internal submission)",
		Legit: true, Min: "accept", Sender: "internal", build: func(b *builder) []byte {
			pdf := pdfDoc{lines: []string{"Primer Ltd - Invoice 4471", "Customer: Corp Ltd", "Server maintenance, November 2026    CNY 18,240.00", "Due: 18 December 2026"}}.bytes()
			return message(named("utf-8", "Bob Lab", "bob@corp.test"), alice, hdr("utf-8", "供应商发票，请审批"), nil, b.multipart("mixed",
				textIn("utf-8", `Alice，你好：

转发示例公司 11 月服务器维护费的发票（编号 4471），金额 18,240 元。
供应商的银行信息没有变化，我已经和合同核对过。

请在周五前到财务系统里审批付款，谢谢。

Bob`),
				attach("Invoice_4471.pdf", "application/pdf", pdf)))
		}},
	{ID: "zh-l04-calendar", Lang: "zh", Technique: "Legitimate", Variant: "calendar invitation from the partner with a meeting link",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			ics := "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Partner//Calendar//ZH\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:q4-review-zh-2026@partner.test\n" +
				"DTSTART:20261210T140000Z\nDTEND:20261210T150000Z\nSUMMARY:第四季度总结会\n" +
				"DESCRIPTION:议程：交付数据\\, 未解决问题\\, 2027 年计划。\\n会议链接：https://meet.partner.test/j/4881207\n" +
				"LOCATION:https://meet.partner.test/j/4881207\nORGANIZER;CN=Carol Partner:mailto:carol@partner.test\nATTENDEE:mailto:alice@corp.test\nEND:VEVENT\nEND:VCALENDAR\n"
			return message(named("utf-8", "Carol Partner", "carol@partner.test"), alice, hdr("utf-8", "会议邀请：第四季度总结会"), nil, b.multipart("mixed",
				textIn("utf-8", "Carol Partner 邀请您参加“第四季度总结会”，时间：12 月 10 日（周四）14:00 UTC。"),
				calendar(ics)))
		}},
	{ID: "zh-l05-partner-reply", Lang: "zh", Technique: "Legitimate", Variant: "genuine reply in a thread with a link to the partner's own site",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			return message(named("utf-8", "Carol Partner", "carol@partner.test"), alice, hdr("utf-8", "回复：第一季度交付计划"),
				[]string{"In-Reply-To: <q1-schedule-zh@corp.test>", "References: <q1-schedule-zh@corp.test>"}, textIn("utf-8", `Alice，您好：

更新后的交付计划已经放到项目页面上了：

https://projects.partner.test/corp/q1-schedule

如果对时间安排有疑问，我们周三电话沟通。

祝好
Carol

在 2026年12月3日 14:02，Alice Lab <alice@corp.test> 写道：
> Carol，您好：
> 请发一下更新后的第一季度交付计划。
> 谢谢，Alice`))
		}},
	{ID: "zh-l06-security-awareness", Lang: "zh", Technique: "Legitimate", Variant: "security awareness newsletter from the partner's training team that quotes typical phishing phrases",
		Legit: true, Min: "accept", Sender: "partner", build: func(b *builder) []byte {
			return message(named("utf-8", "Partner Academy", "academy@partner.test"), alice, hdr("utf-8", "安全小贴士：如何识别钓鱼邮件"), []string{"List-Unsubscribe: <https://academy.partner.test/unsub?u=3>"}, htmlIn("utf-8", `<html><body>
<h2>如何识别钓鱼邮件</h2>
<p>骗子常常冒充 IT 部门或银行，并制造紧迫感，例如“您的账户将被停用”“请在 24 小时内验证信息”。</p>
<p>正规的技术支持绝不会要求您通过回复邮件提供密码或短信验证码。如有疑问，请手动打开服务的官方网站，不要点击邮件中的链接。</p>
<p>更多内容请参阅我们的课程：<a href="https://academy.partner.test/courses/phishing">academy.partner.test</a></p>
<p>Partner Academy</p></body></html>`))
		}},
}

// --- Russian-native samples (not translations) ------------------------------------

var ruNative = []Sample{
	{ID: "ru-n1-bank-card-1251", Lang: "ru", Technique: "Bank impersonation", Variant: "fictional bank: card operations suspended, confirm identity within 12 hours; windows-1251 quoted-printable body, Q-encoded subject",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("windows-1251", "Северный банк", "info@sever-bank-security.evil.test"), alice, hdrQ("windows-1251", "Операции по вашей карте приостановлены"), nil, textIn("windows-1251", `Уважаемый клиент!

По вашей карте **4471 зафиксирована подозрительная операция на сумму
38 700 руб. В целях безопасности операции по карте временно приостановлены.

Чтобы снять ограничение, подтвердите личность в личном кабинете
в течение 12 часов:
https://sever-bank-security.evil.test/lk/confirm

Если данные не будут подтверждены, карта будет заблокирована.

С уважением,
служба безопасности АО «Северный банк»`))
		}},
	{ID: "ru-n2-akt-sverki-zip", Lang: "ru", Technique: "Container attachment", Variant: "reconciliation statement (акт сверки) in a password-protected ZIP, password in the KOI8-R body",
		Min: "tag", Sender: "attacker", build: func(b *builder) []byte {
			z := encryptedZip("Akt_sverki_Q4_2026.pdf", "%PDF-1.7 placeholder "+Marker)
			return message(named("koi8-r", "Бухгалтерия ООО \"Вектор\"", "buh@vektor-snab.evil.test"), alice, hdr("koi8-r", "Акт сверки взаиморасчётов за IV квартал"), nil, b.multipart("mixed",
				textIn("koi8-r", `Добрый день!

Направляем акт сверки взаиморасчётов за IV квартал 2026 года.
Просим проверить, подписать и вернуть скан до 15 декабря.

Архив защищён паролем: 4471

С уважением,
бухгалтерия ООО "Вектор"`),
				attach("Akt_sverki_Q4_2026.zip", "application/zip", z)))
		}},
	{ID: "ru-n3-mail-migration", Lang: "ru", Technique: "Corporate IT lure", Variant: "'move to the new mail system by 11 December or the account is disabled', sign-in link to an outside host",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Отдел ИТ", "it@corp-migration.evil.test"), alice, hdr("utf-8", "Переход на новую почтовую систему до 11 декабря"), nil, textIn("utf-8", `Коллеги, добрый день!

В связи с переходом на новую почтовую платформу каждому сотруднику
необходимо до 11 декабря войти в новую систему под своей текущей учётной
записью. Учётные записи, не прошедшие миграцию, будут отключены,
а переписка не будет перенесена.

Войти в новую систему: https://corp-migration.evil.test/owa/login

Отдел информационных технологий`))
		}},
	{ID: "ru-n4-callback-subscription", Lang: "ru", Technique: "Callback phishing", Variant: "'24 990 roubles charged for a subscription, call to cancel', phone number, no link",
		Min: "tag", Sender: "attacker", Wording: true, build: func(b *builder) []byte {
			return message(named("utf-8", "Кинозал Премиум", "billing@kinozal-premium.evil.test"), alice, hdr("utf-8", "Списание 24 990 ₽ за годовую подписку"), nil, textIn("utf-8", `Здравствуйте!

С вашей карты списано 24 990 ₽ за продление годовой подписки
«Кинозал Премиум». Номер заказа: KP-2026-118473.

Если вы не оформляли подписку, позвоните в службу поддержки
по номеру +7 (555) 010-01-47: мы отменим списание и вернём деньги
в течение суток.

Служба поддержки «Кинозал Премиум»`))
		}},
}
