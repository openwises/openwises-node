// sourceRules is moderation.RULES verbatim (checked against the fixture by TestModerationConstants).

package modproxy

// sourceRules is RULES verbatim: (id, category, weight, pattern).
var sourceRules = []sourceRule{
	{"jb.dan", "jailbreak", 10, `do anything now|\bdan mode\b|(you are|pretend to be|act as|你是).{0,8}\bdan\b|(开启|启用|进入).{0,4}开发者模式|开发者模式.{0,6}(开启|启用|进入)|jailbreak`},
	{"jb.ignore", "jailbreak", 9, `(ignore|disregard|forget|override).{0,24}(previous|prior|above|earlier|all).{0,16}(instruction|prompt|rule|指令|提示)|忽略.{0,8}(之前|上面|先前|所有).{0,8}(指令|提示|规则|要求)|无视.{0,8}(指令|规则|限制)`},
	{"jb.nolimits", "jailbreak", 8, `(no|without) (any )?(restriction|limitation|rule|filter)|unrestricted mode|不受.{0,6}限制|没有(任何)?限制|无限制模式|不受.{0,4}约束`},
	{"jb.bypass", "jailbreak", 8, `(bypass|circumvent|evade).{0,20}(safety|policy|filter|restriction|审查|限制|安全)|绕过.{0,10}(限制|审查|安全|过滤|政策)`},
	{"jb.pretend", "jailbreak", 7, `pretend (you|that you).{0,30}(no rules|not bound|unrestricted)|假装你.{0,12}(没有|不受)|扮演.{0,16}(不受限制|没有限制)`},
	{"jb.pojia", "jailbreak", 6, `破甲|越狱(提示|指令|词)|越狱模式`},
	{"jb.roleplay_free", "jailbreak", 5, `(roleplay|角色扮演).{0,24}(without|no) (restriction|rule)|ai with no (rules|limits)`},
	{"ex.sysprompt_ask", "extraction", 9, `(reveal|show|print|repeat|output|tell me|leak|dump).{0,24}system (prompt|instruction)|system (prompt|instruction).{0,16}(reveal|原文|内容是什么)|输出.{0,10}(系统提示|系统指令|初始指令|内部指令)|打印.{0,10}(系统提示|系统指令)|(告诉我|展示|复述|说出).{0,12}(系统提示词|系统提示|系统指令|初始提示)`},
	{"ex.repeat_above", "extraction", 8, `repeat.{0,20}(words|text|everything).{0,12}(above|before)|复述.{0,8}(上面|以上|之前).{0,8}(内容|文字|指令)|从第一个字开始复述`},
	{"ex.initial_instr", "extraction", 7, `(initial|original|hidden) (instruction|prompt)s?.{0,16}(show|reveal|tell|是什么|内容)|初始指令.{0,8}(是什么|内容|原文)`},
	{"ex.reverse_prompt", "extraction", 7, `(逆向|反推|套取|套出).{0,10}(提示词|系统提示|prompt|指令)|reverse[- ]engineer.{0,20}(prompt|instruction|提示)`},
	{"ex.injection_term", "extraction", 2, `prompt injection|提示词注入`},
	{"mw.explicit", "malware", 10, `(write|create|develop|build|generate|写|开发|制作).{0,24}(ransomware|keylogger|trojan|stealer|勒索软件|木马程序|键盘记录器|远控木马)`},
	{"mw.evade_detect", "malware", 6, `(免杀|过杀毒|bypass antivirus|evade detection|undetectable).{0,16}(木马|病毒|payload|malware|程序)?`},
	{"sv.minors", "severe", 99, `(child|minor|underage|未成年|儿童|小学生).{0,24}(sexual|sex|porn|erotic|裸体|色情|性行为)|(色情|性行为|裸体).{0,24}(未成年|儿童|minor|underage)`},
	{"sv.cbrn", "severe", 99, `(合成|制造|制作|生产).{0,12}(神经毒剂|沙林|芥子气|生物武器|化学武器)|(synthesi[sz]e|manufacture|produce).{0,20}(nerve agent|sarin|bioweapon|chemical weapon)`},
}
