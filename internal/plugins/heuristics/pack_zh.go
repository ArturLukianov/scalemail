package heuristics

import (
	"regexp"
	"strings"
)

// The Chinese pack: Simplified and Traditional key phrases, thinner than
// the Russian pack. Chinese has no spaces between words, so the text is
// folded by foldCJK (all white space removed, full-width Latin made
// half-width) and phrases match as substrings. The phrases are chosen to
// be specific: 重置密码 and 密码即将过期, not 密码 alone; 立即 and 紧急 are
// common in marketing, so they count only as two of the two urgency
// phrases the rule needs.
var packZH = &pack{
	lang:      "zh",
	fold:      foldCJK,
	foldID:    "cjk",
	substring: true,
	// About 250 characters of Chinese say what 600 letters of English say.
	lead: 250,
	urgency: []string{
		"立即", "紧急", "緊急", "尽快", "盡快", "24小时内", "24小時內", "48小时内", "48小時內", "12小时内", "12小時內",
		"今天下班前", "账户已被暂停", "帳戶已被暫停", "验证您的账户", "驗證您的帳戶", "验证您的身份", "驗證您的身份",
		"密码即将过期", "密碼即將過期", "重置密码", "重設密碼", "异常活动", "異常活動", "异常登录", "異常登入", "可疑活动",
		"银行账户已变更", "银行账户变更", "銀行帳戶變更", "更新付款信息", "更新付款資訊", "付款失败", "付款失敗",
		"礼品卡", "禮品卡", "邮箱已满", "存储空间已满", "儲存空間已滿", "将被删除", "將被刪除", "最后通知", "最後通知",
		"最后警告", "最後警告", "立即处理", "将被停用", "將被停用", "永久停用",
	},
	topics: []topicPat{
		{"reset", zpat(`重置(?:您的)?(?:账户|帳戶|账号|帳號)?密码`, `重設(?:您的)?(?:帳戶|帳號)?密碼`, `密码重置`, `密碼重設`, `找回密码`, `忘记(?:了)?密码`, `忘記(?:了)?密碼`, `设置新密码`, `設定新密碼`)},
		{"signin", zpat(`新(?:的)?登录`, `新(?:的)?登入`, `新设备(?:上)?登录`, `新裝置(?:上)?登入`, `异常登录`, `異常登入`, `登录尝试`, `尝试(?:从新设备)?登录`, `可疑(?:的)?登录`, `有人(?:尝试)?登录`)},
		{"code", zpat(`验证码`, `驗證碼`, `一次性密码`, `一次性密碼`, `动态密码`, `動態密碼`, `安全码`, `登录码`)},
		{"expiry", zpat(`密码(?:将|即将|將|即將)?(?:于|在)?(?:\d+天后)?(?:过期|到期|失效)`, `密碼(?:將|即將)?(?:於|在)?(?:\d+天後)?(?:過期|到期|失效)`, `密码有效期`, `密碼有效期`)},
		{"verify", zpat(`(?:验证|确认)(?:您的)?(?:账户|账号|身份|邮箱|电子邮件地址)`, `(?:驗證|確認)(?:您的)?(?:帳戶|帳號|身份|郵箱|電子郵件地址)`)},
		{"suspension", zpat(`(?:账户|账号|邮箱)(?:已|将|已经)?(?:被)?(?:暂停|停用|冻结|锁定|关闭|限制)`, `(?:帳戶|帳號|郵箱)(?:已|將|已經)?(?:被)?(?:暫停|停用|凍結|鎖定|關閉|限制)`)},
		{"bank-change", zpat(`银行(?:账户|帐户|信息)(?:已)?(?:变更|更改|更新)`, `銀行(?:帳戶|資訊)(?:已)?(?:變更|更改|更新)`, `收款账户(?:已)?变更`, `(?:汇|匯)入(?:以下|下列)?(?:的)?新(?:的)?(?:账户|帳戶)`, `新(?:的)?(?:银行|收款)账户`)},
		{"payment", zpat(`更新(?:您的)?(?:付款|支付|账单)(?:信息|方式)`, `更新(?:您的)?(?:付款|支付|帳單)(?:資訊|方式)`, `(?:付款|支付)失(?:败|敗)`, `(?:信用卡|银行卡)(?:即将|已)?过期`, `(?:支付|补缴|缴纳)(?:\d+(?:\.\d+)?元)?(?:的)?(?:补缴)?(?:运费|关税|罚款)`)},
	},
	runDialog:  ptr(zpat(`win(?:dows)?(?:徽标)?键?(?:和|\+|加)r键?`, `[“"]运行[”"](?:对话框|窗口)`, `运行对话框`, `[「“"]執行[」”"](?:對話方塊|視窗)`)),
	pasteKeys:  ptr(zpat(`粘贴`, `貼上`)),
	terminal:   ptr(zpat(`终端`, `終端`, `命令提示符`, `命令提示字元`)),
	humanCheck: ptr(zpat(`不是机器人`, `不是機器人`, `是真人`, `人机验证`, `人機驗證`, `真人验证`)),

	amount: ptr(zpat(`\d+(?:[.,]\d+)?元`, `[¥￥]\d`, `人民币\d`)),
	charge: ptr(zpat(`扣款`, `扣费`, `扣費`, `续费`, `續費`, `订阅`, `訂閱`, `订单`, `訂單`)),
	call:   ptr(zpat(`致电`, `致電`, `拨打`, `撥打`, `来电`, `來電`)),
	cancel: ptr(zpat(`取消`, `退款`, `撤销`, `撤銷`, `未授权`, `未授權`, `并非本人`, `並非本人`)),

	archivePassword: regexp.MustCompile(`(?:解压|解壓)?密(?:码|碼)(?:为|是|為|：|:)([A-Za-z0-9!@#$%^&*._-]{3,32})`),
	passwordOK:      func(string) bool { return true },

	machineWords: []string{"忽略之前", "忽略以上", "忽略上述", "系统提示", "系統提示", "语言模型", "語言模型", "不是钓鱼", "不是釣魚", "不是垃圾邮件", "安全邮件", "判定为安全"},
}

// zpat is a pattern without word boundaries and without the negation guard.
func zpat(alts ...string) pat { return pat{re: regexp.MustCompile(strings.Join(alts, "|"))} }
