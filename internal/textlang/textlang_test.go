package textlang

import (
	"strings"
	"testing"
)

func TestDetect(t *testing.T) {
	tests := []struct {
		name, text, script, guess string
	}{
		{"english", "Hello Alice, we received a request to reset the password for your account. If you did not ask for it, you can ignore this message.", Latin, "en"},
		{"german", "Sehr geehrte Frau Lab, bitte prüfen Sie die Rechnung. Die Zahlung ist bis zum Monatsende fällig, und wir danken Ihnen für die Zusammenarbeit.", Latin, "de"},
		{"french", "Bonjour Alice, vous trouverez la facture dans le document joint. Merci de vérifier les montants avant la fin du mois pour que nous puissions la régler.", Latin, "fr"},
		{"spanish", "Hola Alice, adjuntamos la factura del mes. Por favor, revise los importes y confirme el pago antes del viernes. Gracias por su colaboración.", Latin, "es"},
		{"russian", "Здравствуйте, Алиса! Мы получили запрос на сброс пароля для вашей учётной записи. Если вы не запрашивали сброс, просто проигнорируйте это письмо.", Cyrillic, "ru"},
		{"ukrainian", "Вітаємо, Алісо! Ми отримали запит на скидання пароля для вашого облікового запису. Якщо ви не надсилали запит, просто проігноруйте цей лист.", Cyrillic, "uk"},
		{"chinese simplified", "Alice，您好：我们收到了重置您账户密码的请求。如果您没有申请重置密码，请忽略此邮件。", Han, "zh"},
		{"chinese traditional", "您好：我們收到了重設您帳戶密碼的請求。如果您沒有申請，請忽略此郵件。", Han, "zh"},
		{"japanese", "アリスさん、こんにちは。お客様のアカウントのパスワード再設定のリクエストを受け付けました。", Kana, "ja"},
		{"korean", "안녕하세요 앨리스님, 계정 비밀번호 재설정 요청을 받았습니다. 요청하지 않으셨다면 이 메일을 무시하세요.", Hangul, "ko"},
		{"arabic", "مرحبا أليس، لقد تلقينا طلبا لإعادة تعيين كلمة المرور الخاصة بحسابك.", Arabic, ""},
		{"greek", "Γεια σου Αλίκη, λάβαμε ένα αίτημα επαναφοράς του κωδικού πρόσβασης του λογαριασμού σου.", Greek, ""},
		{"bulgarian has no guess", "Здравейте, Алиса! Получихме заявка за смяна на паролата на вашия профил. Ако не сте я изпратили, игнорирайте това писмо.", Cyrillic, ""},
		{"polish is latin without a guess", "Dzień dobry, otrzymaliśmy prośbę o zresetowanie hasła do Twojego konta. Jeśli to nie Ty, zignoruj tę wiadomość i nic nie rób.", Latin, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Detect(tt.text)
			if r.Script != tt.script || r.Guess != tt.guess {
				t.Errorf("Detect = %s/%s, want %s/%s (%+v)", r.Script, r.Guess, tt.script, tt.guess, r.Parts)
			}
		})
	}
}

func TestDetectShortTextsGiveNoGuess(t *testing.T) {
	for _, s := range []string{"", "Hi", "See attached.", "Спасибо!", "Счёт во вложении", "谢谢", "OK, thanks, Bob"} {
		if r := Detect(s); r.Guess != "" {
			t.Errorf("Detect(%q) guessed %s/%s", s, r.Script, r.Guess)
		}
	}
	if r := Detect("ok"); r.Script != "" {
		t.Errorf("two letters got script %q", r.Script)
	}
}

func TestDetectIgnoresMarkupAndLinks(t *testing.T) {
	// A short Russian text inside an English-looking HTML shell and long
	// links is still Russian.
	html := `<html><head><meta charset="utf-8"></head><body style="font-family:Arial"><div class="container">` +
		`<p>Здравствуйте! Ваш почтовый ящик переполнен, и новые письма не доставляются. Подтвердите учётную запись.</p>` +
		`<a href="https://corp-mail-support.evil.test/quota/upgrade?user=alice&amp;source=newsletter&amp;campaign=december">https://corp-mail-support.evil.test/quota/upgrade</a>` +
		` alice@corp.test &nbsp; &copy; 2026</div></body></html>`
	r := Detect(html)
	if r.Script != Cyrillic || r.Guess != "ru" {
		t.Errorf("Detect = %s/%s, want cyrillic/ru (%+v)", r.Script, r.Guess, r.Parts)
	}
}

func TestDetectLookalikeObfuscation(t *testing.T) {
	// English words with Cyrillic look-alike letters stay English, and a
	// Russian word with a Latin "a" stays Russian.
	en := "Plеаsе vеrify your ассount within 24 hours or your mаilbox will be suspended and all messages deleted from the server."
	if r := Detect(en); r.Script != Latin || r.Guess != "en" {
		t.Errorf("English with look-alikes: %s/%s (%+v)", r.Script, r.Guess, r.Parts)
	}
	ru := "Пoдтвердите вашу учётную запись в течение суток, иначе пароль будет сброшен и доступ к почте заблокирован."
	if r := Detect(ru); r.Script != Cyrillic || r.Guess != "ru" {
		t.Errorf("Russian with look-alikes: %s/%s (%+v)", r.Script, r.Guess, r.Parts)
	}
}

func TestDetectMixed(t *testing.T) {
	text := "Уважаемые коллеги, напоминаем о плановых работах на почтовом сервере в субботу. " +
		"Dear colleagues, this is a reminder of the planned maintenance of the mail server on Saturday morning."
	r := Detect(text)
	if r.Script != Mixed {
		t.Fatalf("script %q, want mixed (%+v)", r.Script, r.Parts)
	}
	if len(r.Parts) != 2 {
		t.Fatalf("parts %+v", r.Parts)
	}
	got := map[string]string{}
	for _, p := range r.Parts {
		got[p.Script] = p.Guess
	}
	if got[Cyrillic] != "ru" || got[Latin] != "en" {
		t.Errorf("parts %+v", r.Parts)
	}
	// A Russian letter with an English footer is Russian.
	long := strings.Repeat("Добрый день! Направляем вам договор и счёт на оплату, просим подписать и вернуть скан. ", 3) +
		"Sent from my phone."
	if r := Detect(long); r.Script != Cyrillic || r.Guess != "ru" {
		t.Errorf("Russian with footer: %s/%s", r.Script, r.Guess)
	}
}

func TestDetectBoundedInput(t *testing.T) {
	r := Detect(strings.Repeat("пароль ", 100000))
	if r.Letters > maxInput {
		t.Errorf("counted %d letters of a cut input", r.Letters)
	}
}
