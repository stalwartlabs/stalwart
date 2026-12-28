/*
 * SPDX-FileCopyrightText: 2017 Sergey Potapov <blake131313@gmail.com>
 * SPDX-FileCopyrightText: 2014 Titus Wormer <tituswormer@gmail.com>
 * SPDX-FileCopyrightText: 2008 Kent S Johnson
 * SPDX-FileCopyrightText: 2006 Jacob R Rideout <kde@jacobrideout.net>
 * SPDX-FileCopyrightText: 2004 Maciej Ceglowski
 *
 * SPDX-License-Identifier: MIT
 */

// Language profiles, alphabets and script ranges of https://github.com/greyblake/whatlang-rs 0.18.0

pub struct Profile {
    pub lang: &'static str,
    pub alphabet: &'static str,
    pub trigrams: &'static str,
}

pub struct Group {
    pub name: &'static str,
    pub profiles: &'static [Profile],
}

pub struct ScriptRanges {
    pub script: &'static str,
    pub ranges: &'static [(u32, u32)],
}

pub const SCRIPTS: &[ScriptRanges] = &[
    ScriptRanges {
        script: "Latin",
        ranges: &[
            (0x61, 0x7a),
            (0x41, 0x5a),
            (0x80, 0xff),
            (0x100, 0x17f),
            (0x180, 0x24f),
            (0x250, 0x2af),
            (0x1d00, 0x1d7f),
            (0x1d80, 0x1dbf),
            (0x1e00, 0x1eff),
            (0x2100, 0x214f),
            (0x2c60, 0x2c7f),
            (0xa720, 0xa7ff),
            (0xab30, 0xab6f),
        ],
    },
    ScriptRanges {
        script: "Cyrillic",
        ranges: &[
            (0x400, 0x484),
            (0x487, 0x52f),
            (0x2de0, 0x2dff),
            (0xa640, 0xa69d),
            (0x1d2b, 0x1d2b),
            (0x1d78, 0x1d78),
            (0xa69f, 0xa69f),
        ],
    },
    ScriptRanges {
        script: "Arabic",
        ranges: &[
            (0x600, 0x6ff),
            (0x750, 0x7ff),
            (0x8a0, 0x8ff),
            (0xfb50, 0xfdff),
            (0xfe70, 0xfeff),
            (0x10e60, 0x10e7f),
            (0x1ee00, 0x1eeff),
        ],
    },
    ScriptRanges {
        script: "Mandarin",
        ranges: &[
            (0x2e80, 0x2e99),
            (0x2e9b, 0x2ef3),
            (0x2f00, 0x2fd5),
            (0x3005, 0x3005),
            (0x3007, 0x3007),
            (0x3021, 0x3029),
            (0x3038, 0x303b),
            (0x3400, 0x4db5),
            (0x4e00, 0x9fcc),
            (0xf900, 0xfa6d),
            (0xfa70, 0xfad9),
        ],
    },
    ScriptRanges {
        script: "Devanagari",
        ranges: &[(0x900, 0x97f), (0xa8e0, 0xa8ff), (0x1cd0, 0x1cff)],
    },
    ScriptRanges {
        script: "Hebrew",
        ranges: &[(0x590, 0x5ff)],
    },
    ScriptRanges {
        script: "Ethiopic",
        ranges: &[(0x1200, 0x139f), (0x2d80, 0x2ddf), (0xab00, 0xab2f)],
    },
    ScriptRanges {
        script: "Georgian",
        ranges: &[(0x10a0, 0x10ff)],
    },
    ScriptRanges {
        script: "Bengali",
        ranges: &[(0x980, 0x9ff)],
    },
    ScriptRanges {
        script: "Hangul",
        ranges: &[
            (0xac00, 0xd7af),
            (0x1100, 0x11ff),
            (0x3130, 0x318f),
            (0x3200, 0x32ff),
            (0xa960, 0xa97f),
            (0xd7b0, 0xd7ff),
            (0xff00, 0xffef),
        ],
    },
    ScriptRanges {
        script: "Hiragana",
        ranges: &[(0x3040, 0x309f)],
    },
    ScriptRanges {
        script: "Katakana",
        ranges: &[(0x30a0, 0x30ff)],
    },
    ScriptRanges {
        script: "Greek",
        ranges: &[(0x370, 0x3ff)],
    },
    ScriptRanges {
        script: "Kannada",
        ranges: &[(0xc80, 0xcff)],
    },
    ScriptRanges {
        script: "Tamil",
        ranges: &[(0xb80, 0xbff)],
    },
    ScriptRanges {
        script: "Thai",
        ranges: &[(0xe00, 0xe7f)],
    },
    ScriptRanges {
        script: "Gujarati",
        ranges: &[(0xa80, 0xaff)],
    },
    ScriptRanges {
        script: "Gurmukhi",
        ranges: &[(0xa00, 0xa7f)],
    },
    ScriptRanges {
        script: "Telugu",
        ranges: &[(0xc00, 0xc7f)],
    },
    ScriptRanges {
        script: "Malayalam",
        ranges: &[(0xd00, 0xd7f)],
    },
    ScriptRanges {
        script: "Oriya",
        ranges: &[(0xb00, 0xb7f)],
    },
    ScriptRanges {
        script: "Myanmar",
        ranges: &[(0x1000, 0x109f)],
    },
    ScriptRanges {
        script: "Sinhala",
        ranges: &[(0xd80, 0xdff)],
    },
    ScriptRanges {
        script: "Khmer",
        ranges: &[(0x1780, 0x17ff), (0x19e0, 0x19ff)],
    },
    ScriptRanges {
        script: "Armenian",
        ranges: &[(0x530, 0x58f), (0xfb13, 0xfb17)],
    },
];

pub const GROUPS: &[Group] = &[
    Group {
        name: "LATIN",
        profiles: &[
            Profile {
                lang: "Spa",
                alphabet: "abcdefghijklmnopqrstuvwxyz¡¿áéíñóúü",
                trigrams: " deos de  lala  y  a es ón iónrecereder coe lel en ienchoentechcióacio aa p ela lal as e d enna onas dda nte toad enecon pr sutod seho los peperers loo d tician dcio esidaresa ttieionrsote do  inson re lito dadtade sestproquemen poa eodanci qu unue ne n es ylibsu  nas enacia e etra paor adoa dnesra se uala cer porcomnalrtaa sber o ones pdosrá stalesdesibesereraar ertter dialel dntohosdelicaa as nn cociimiio o ere y le cantcci aslasparame cuiciaraencs tndi soo smietosunabredicclas le al pprentro tialy anidn pa ymanomoso n l alalis ano  igs se pntaumatenguaadey esocmo  fuiguo pn thumd dranriay dadativl ecas cavidl ts cidodasdiss i hus onadfun maracndaelisarund acunimbra udiee iquia i halar trodoca tico yctilidorindoari meta indesacuaun iertalespsegeleonsitoontivas hd ynosistrse lecieideediecciosl mr emedtorstin arimuiepletriibrsuslo ectpeny can e hn serntarl yegugururaintondmatl rr aisfote",
            },
            Profile {
                lang: "Eng",
                alphabet: "abcdefghijklmnopqrstuvwxyz",
                trigrams: " ththe anhe nd andion ofof tio toto on  inal atiighghtrig rior entas ed is ll in  bee rne oneveralls tevet t frs a ha rety ery ord t prht  co eve he ang ts hisingbe yon shce reefreryon thermennatshapronaly ahases for hihalf tn an ont  pes o fod inceer onsrese sectityly l bry e eerse ian e o dectidomedoeedhtsteronare  no wh a  und f asny l ae pere en na winitnted aanyted dins stath perithe tst e cy tom soc arch t od ontis eequve ociman fuoteothess al acwitial mauni serea so onlitintr ty oencthiualt a eqtatquaive stalie wl oaref hconte led isundciae fle  lay iumaby  byhumf aic  huavege r a woo ams com meeass dtec lin een rattitplewheateo ts rt frot chciedisagearyo oancelino  fa susonincat ndahouwort inderomoms otg temetleitignis witlducd wwhiacthicaw law heichminimiorto sse e bntrtraeduountane dnstl pd nld ntas iblen p pun s atilyrththofulssidero ecatucauntien edo ph aeraindpensecn wommr s",
            },
            Profile {
                lang: "Por",
                alphabet: "abcdefghijklmnopqrstuvwxyzàáâãçéêíóôõú",
                trigrams: "os de  de a  e o dto ão  dientda itoem  coeitas dires irerei seçãoadea pdade ds dmenntedo s e pr pedos to daa ao e o o aesscontodque qute e a doal residam d in ouer sso na re poa s liumaciaar proe ea d teaçãa t es suou ue s ptosa edesra comno ameia e ptemnto pais esttraõesna s oodadassersoas npeso ps ao se o em as à o oaisberadooa o te smansuaua  no osa cterçõeerdlibrdas snciibee nicaodoso nalntrs thumura aoonaual soor ma stao ca nprearaeraonse tr aparo à huindporcioriam as c uma lguaran enndio ie craçionnidacianosoce roci acundsennosnsirecimealiintum pernac alm or p fundoontaçõ igigufunnta maunicçãere exa i meeseriol da os hpeladapriideam m ppods fém a fio odeca italidtive fvidr eespndaomoe lnaço ranta qtadliciva favers lialclanguing camo der vieliistta se atiiosidor oecidis une ir decço qs iquaênca mseustininuerrarcasaosensguéiassiduémturdamsseao elal efortecote plena trm ctro niicorot",
            },
            Profile {
                lang: "Ind",
                alphabet: "abcdefghijklmnopqrstuvwxyz",
                trigrams: "an ang dang  peak  ke meata sedankan di behakberperranngayaneng ya haasaganmenaranyan pn dn ka dtan atat oraalasan baap erhn brhaya  mag ba spenebaas aanuk ntu oretitasakatiabanset unn stern y tek mtukbasiaplambebam  dek akebn mi duntamadalah ikadakebep osa punmemn henddenra elari nda sadi ma a mn tk dn anggtaumangareriasi tiun al adaum a plakariau  nenega bngsta olelehertersidak hanagsadarukatidbatsiaeraeh dapiladilh datusamia i m inlanahauantu ai t da ag dharsemna apaserenakatuaterberlmasrtaegaungnanempn ukuml dg s huka entpatmbaagantaadi sueniukun ihukindar rgai sakundisuani rushansi carnny lain u dik ua lahrikusiembannmerianggalaimina uluaemaemuargdundipa tmatayarbuaruerkrkainiekaa krakkesyatibanasrmaerneses pnus puanuina tamelmuakelk sus ndunakda syadaspemlinut yaramiupuseoaikeorinyauptakipeingtin andikuarilig trsesarantg pa naksain jat p umg mdirksaumukepmumi kecaratm ph pabasesm m",
            },
            Profile {
                lang: "Fra",
                alphabet: "abcdefghijklmnopqrstuvwxyzàâçèéêëîïôùûüÿœ",
                trigrams: " dees de ionnt et tio etent lala e don ne oite lle  les de pt datiroi drdroit  à  coté ns te e smenre  tocon l’touque qules sodesson peons uns ls e prue  pae ct lts onn aue aemee e liontantoututet àresers sace  a trepera dctier libité enux  reen rsoà l ou inlleun natou nnen dune d’ separnteus ur s sansdana pr lproitsés t piree ts psa  déondé da lnceertauxommnalme  na foiqu certéectalebert as a dammeibesane r pocomal s cquiourt e nee nousr daliter difone oau  chairui ell eslits nissératessocautociêtrienintdu estététrapou plratar ranrais oonaainclaégaancrs eurprin ce ms tà u dourebreut  êtage étnsisureinsenserndiensessntrir  macian pst a c dul e sublige rés rée qassndapeuée l’a tea statil tésaisu dineindé equ’ acs in tt cn al’ht qsoit scunrit égoir’enntahom onn e moie ignrelnnat il n trillples él’ereca rotesseuniidéives ut êinsact fan s vigal asligssapréleue flicdisver nutenssirottecs mabl",
            },
            Profile {
                lang: "Deu",
                alphabet: "abcdefghijklmnopqrstuvwxyzßäöü",
                trigrams: "en er der unnd undeinungcht deichschng  geie cheech didierecgenineeit rech  dan dverhen zut d auht  halicit tenrei bein  ve in eindeaufdenedezu n suf frene teres  jejedn u anseiand frrunat  see udasheis rhtehatnscnger has ens alerellet a wen grdenteesemen ododenerg dallt uerste nen sod dn abenlei gr vowere aegeion stigele cha mehafaftn jren ererkentbei sieihihekeierdtign ion lunr dlengemiesgrutliuntchuerngesende sft st isttioati glstagunmitsenn n nan zite wir geice eei lier sn wglemeide uchem chlnatrcht wdesn ehrealesprd fachsser e scurcr mniee ffene ge d nidurdarint dugehiedt s mialtherhabf gsicstetaaaathe angruchlitz emeabeh an vnungegarfrf ehepru iserfe mansndle btunn od gn rr vwieberr aarbbest ih dr wr b ihd sigkgkenspdigemaellerun finsrbeffeescigugerstrkene vgewhanindrt  arießn hrn manr ihututzd als ebevonlter orlietztraausdethule ionenneiscsonselet ohnt gsam farstrklseriemg vt zerr",
            },
            Profile {
                lang: "Jav",
                alphabet: "abcdefghijklmnopqrstuvwxyzèé",
                trigrams: "ng an ang kaingkan saak lan lahak ha pa manggarasa abene  inn kant ngtannin anngaataen ran bamanbananehi n uongra nthakeke thi dawonuwoungngs uwasagsabensabanaakabeba kg pnanndaadiat awasanni dang kpaneba bee kg sanibas prdhaayaganya wa di marn s wata a sg u nae harba na ba ln n utyann pasig dhanah g n tu umas wendakrbedar diggosarmatk ha aiya unundenikabbe artka umaoran balan mngkrtai h orgaryatkaral a mn ina g begaprainakakg aa ptumnyakalgergge takati kenaonikas pedadagag mduwk kutauwe si neadhpa n ago andi l kenunnalnguujuapaa dt mi pminibaer  lianusakperamagaywarpadgguha indtawrasn laliengawia u biwe badnduuwaawebakaseeh  menegpri kuronih g tbisijii te p piabaisambainia wg likan tebundhar sinlakur mramenku  wee sa iliy ikayoribnglamiargnasyomwaeut konae rapaku tediltinrgajudumu asrakbedk bil kaph kjink a nde di s lui wekamumum uhaate mik pgoneda tibutn dr konautotowwatgkasi umrk loma",
            },
            Profile {
                lang: "Vie",
                alphabet: "abcdefghijklmnopqrstuvwxyzàáâãèéêìíòóôõùúýăđĩũơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ",
                trigrams: "ng \u{323}c \u{301}c  qu tha\u{300} nh  ng\u{323}i  nhva\u{300} va\u{300}n uyê ph caquyê\u{300}nyê\u{300}\u{300}i  ch\u{300}nh tr cungưi ngươươ\u{300}\u{301}t ơ\u{300}i gia\u{301}c co\u{323}t o\u{301} c tư\u{323} n tca\u{301}ông khươ\u{323}ơ\u{323}c tư đưiê\u{323}đươi\u{300}n\u{301}i  haco\u{301}i đgia đêpha moo\u{323}imo\u{323}nhưn ncu\u{309} ba\u{323}n \u{309}a u\u{309}an c\u{300}u \u{303}ngân ê\u{300}uâ\u{301}t bitư\u{323}hôn vig t lan đđê\u{300}nhâ tit c đôên ba\u{309}hiêu c tôdo hân doch \u{301} q\u{300} t na\u{301}n ay  hia\u{300}n\u{323} dơ\u{301}iha\u{301} đihayg n môô\u{301}cuô\u{301}n vô\u{323}ihư\u{303}thư\u{301}p quô ho\u{323}p na\u{300}a\u{300}o\u{300}ng\u{309}n i\u{323} \u{301}chôn \u{300}o khôc hi cc đ hôi vtro đa\u{301}ngmô\u{323}i tô\u{323}tg via \u{323}nga\u{309}nươ\u{301}ư\u{303}n\u{309}ngh thư ê\u{323}nn bô\u{323}ca\u{309} la\u{300}c cg c đo\u{309} cn hha\u{300}hô\u{323} bâa\u{303} \u{300}y  vơ\u{323} t\u{309}i iê\u{301} côt tg đư\u{301}ciên vêviêvơ\u{301}h vơ\u{301}cư\u{323}câ\u{323}ttha\u{309}m rononga\u{301}pg bhươ sưa csư\u{323}\u{309}o a\u{309}oh cê\u{309} o vuâ\u{323}a mê\u{301} ia\u{301}\u{300} cchoquaha\u{323}u\u{323}c mi\u{300} nphâc qcôno ca\u{301} i ha\u{323}i hơ\u{303} h cưn lbi\u{323} lubâ\u{301}ca\u{309}i\u{301}nh đ xađô\u{323}g hc nc pthua\u{309}iê\u{323}  hư\u{301} co n nưô\u{301}n\u{301}o a\u{301}oxa\u{303}oa\u{300}y tha\u{309}tô\u{323}\u{323} c tâthô dum vmi\u{300}ho hư\u{301}ê\u{323}c\u{301} thơ\u{323}a\u{301}nn pcu\u{303}u\u{303}niê\u{309}ô\u{301}itiêê\u{300} hâ\u{301}ơ\u{323}phoay đchio hơ\u{309} a\u{300}y\u{309} tđo\u{301}c lvê\u{300}\u{300} đi bkhac b đâluâai \u{309} nđô\u{301}ê\u{301}thư\u{323}trip qnươdu\u{323}hi\u{301}g qyênho\u{323}\u{301}nh ta băc gn gthêo tc vam c man ",
            },
            Profile {
                lang: "Ita",
                alphabet: "abcdefghijklmnopqrstuvwxyzàèéìòù",
                trigrams: " dito  deion inla e ddi ne  e ziore le ni ellonellarita do ddelittiridir coti essent alazittote i di ieretà  prndie laleo ainde ee igninteconi eli a s unmenogn neuo  ogidue aividuovid estti hadiv lia pno allproza atopersseser soi s la sue p peibena a l ilbere nil alilibha chein o se s quo eia e c rinzata ntohe onio i o stao cnel a o pnaze oso  poo hglii uondi cersamei plleun erari verro el unaa c chertua i assirtàa eei disant l tata aonaual leitàareter adnit daprideià ecia st sinalesttutistcomuni edono nasuaal si anz pa rerazguaitaresdersocmano oad i oesequeenzed  seio etton  tudicà dsiai rrsoocirioariquaialpreichratientraaniumase ll eria no n umdo araa tzzaer triatticoposscii lsonndapare ufon fontiuzistruttatisenintnesiar i hian cstichiannra  egeguispbilonta r norop meoprost mauesicassotalciesunlitoreinaitetan ranongiod ae rdevi ml iezzizi cunnorà a ittarialiacosssudall p asassopove eve",
            },
            Profile {
                lang: "Tur",
                alphabet: "abcdefghijklmnopqrstuvwxyzçöüğış\u{307}",
                trigrams: " ve have lerlarir in hak heherbirer an arıeriya  biak r hetiın iyeyet kaasıını oltleeyakkıaraakketlsınesina de ek  tandaini builerınrinveyne klae hineır ereamadırn h saınasine kle  gemasındnını v valanlmaerkrkenmatinrle teninakla vda  deletille marden riyayanı  hü şae bk vkınk h memilsan ilsi rdıe ddanhürvaranae akeset mesşahdir miretrri seolaürrirlbu mak mamekn ekı n vn iliklle ed hin ba h bansa işelikar içı halali ulurakevle ini re r şemeetme tik e sa biş n khaindeaiz eşizdun olmhiçzdiar unmma  göilmlmeim n ttirdilmale gi v kolune emelketık n selela el r vedeşitilieşiylaa i ananı etrı ahs yası edisiyt vi bse içiçinbulame damişmaytima ktmer binsyannlamle dieyegerye uğuerddinser mümemvle kenamindlenekees  kin mit  in kurşıa sarş ayemllekorurmekorrdei m sotüral lameninun uykenhsıi ia dri devün a mr ameycakıylmaze veceadeiç şmamsete tünimskime yşı endk gndialı celemöğrütük ir t öğbütanl bü",
            },
            Profile {
                lang: "Pol",
                alphabet: "abcdefghijklmnopqrstuvwxyzóąćęłńśźż",
                trigrams: " prnie i ie pra poanirawia niawiego  doch egoiekowi niścici a pdo awo czoścych maek rze naprz w wo ej  zanośczłzłoeniwa  jełowi pwololn lurod ka wolnowszy cma ny każażdo dstwowady żdy wyrzystaecz swdzii we pczntwana zysów szyub luba westkiek mwan spają wse wpowposnycracspoać a iczeszenegystjak jao ppodacjne ństaromi  z i inar kooboawa roi njączecznezandow róiejzy zenniconyaw i zczyno nejo srówodncy ównodzo wo zjegedno oakimieienkol inziebezamieńsowodno ob or sta sni orzo uym stętępłecjedi k osw clwiez olwołepołcjiy wo nwia bektóa jznazynowewobka wycowyji  odalninnjesiczh pi ssięa oją ostkrast szaswowarczarozy sraznikaraoraludi oa zzes krranowsechw pdówą ppopa ntkistkganzonraje oieci l siże eka kt deem tórię wnilniejsiniododniełnkowpeła drondekpieudzbodnanh idstiegtawz pz wzeńgodiu anolar toy za kaleklatrzzawiche iierikodzychnw zby kówadzeklywaju ochkorsoboczosou pdu tyctanędz mie s taki ",
            },
            Profile {
                lang: "Ron",
                alphabet: "abcdefghijklmnopqrstuvwxyzâîăşţ",
                trigrams: " deși  șire  înarete de ea ul reple eptdree d drie în e aateptu satul pror e p pela e sori la color orii reace au tatați a  caent fialeă aa s arersperice liuria dal  ree cricnă i se oei tur sălibconmenibeberrsosă tățsau acilopriății ai lcarl lter ințiecă soaoanțiilă teari a p alrile șanăin nalprei îuniui se e ferei de îita unertiletă a o sei șpenia elefiei ca lacententreni căală niireă dproesta c cu nun cluieriona assalândnațecui prininț sură e n omicinu i noatăril d totor di naiun poocitreni stesocegai ogal so tră pa an mstava ă îfi resreculunicdinsa cland  mo ce auaralitinti ecesuieat rarrelieionse elegnită f îma îacte lru u dntaa fialra ă c egță  fai frtătrutarți ă șionntudepamei irebectalil cemenden aiteebubuiât ilitoadec o plivățnt e ru cța t îl șcu rtaciaanețioca ităpoacțiîmpbilr ș stomuățățiurieumamân maanințacurerau atraoar ext siilta ritrotmodtririvod licriiezemanînvne nvăa șcti",
            },
            Profile {
                lang: "Hrv",
                alphabet: "abcdefghijklmnopqrstuvwxyzćčđšž",
                trigrams: " pr i je ravprama  naima svna ti a pnje poa sanja ivo ko da vatva no  zai so ija avo u  imsvai p bie sju tkoo nli ilivanava slih ne ost drije nejedslo rau slobobo osbod da koovanjakoji datkiti ilstvpriom im  je ob su kai ii ne ivjei use drubitvojatii oćena oo pa ba nući seenjstia uedndjelo ćav morazu p odranni roda ksu arodrćsvoakou irćaa jmijji nihenie ne o njpreposćivojeenoe pnarodanimovoajura ći og novivaa dnosbrabili bavna zjene dve oratvajelstamoru ocijprooviza jerka snoilojemredem ljuosnoji izaci doljei m niodnnomjeg djvnovimelju zo drado om idu uje sanite b stoj tita ćdnoe uo su dećuanidnanaknststu sme ku uan govnjujućalnm stu a rćovjanu no kistću te tvoansštinu aranapm pnićoljbud buediovji vpodsamobrtel miinazaše mašt vjonanjijek tadućija ćotuph pojasmiada oposounasobodudniruguduao di avitnojimituitkće odravemećnogdinsvi ćikakklarimakveloštvitevoljetopćpottanak nicnacuće sk meven",
            },
            Profile {
                lang: "Nld",
                alphabet: "abcdefghijklmnopqrstuvwxyzàèéëïĳ",
                trigrams: "en de an  devan va en heingchtderng n dn vet een geechn everrecnde ee re beedeer e vgendenhetten te in opn i velij ziereelizijijkte oorht ensn oandt oijniedke  oneidop  vojn id ondin sch vraarn zaan ierderijmenrenordheihte weeftn gft n wor n heefvriwor meheeal t rof le  ofatig ve beni aalle won ae ond r hvoo alegen terk da nat hstajkeat natngee eend stom e gtien bstediee rerwwele sr d omij digt eigeterie gelre jhet d zae mersijhnigzalnied vns d ee we nestelebes dog echevolge ezee dig gindathapchaeke dionae alkenstard grtelmin towaalenelklinemejk n sdelstrhanevegroichvendoo wat vit overinaatn nwetuitijdze  zoion ovdezgemmettiobbeach nihedst alliesperhebebbe itoees taan mnteienel ninalebendaasti mameekinpene hwerontiettigg os e erigdeteanglannscemamant gis begherescbijd orontinnaleerp vediermitet wt a hurwiwijijsr ewegjs rminaat bapprwe bit zkerameeriken anar  latregerrditaneitgdeg id zoep",
            },
            Profile {
                lang: "Uzb",
                alphabet: "abcdefghijklmnopqrstuvxyzʻ",
                trigrams: "larishan ga ar  va bida va ir  huigash uqushibirquqhuqgan bo haining a er b talisni inglikidaoʻliliarininon ins inadinsosoniy  oʻlan madirhi kinhari bash yoboʻ mudanuqiilaegaqlar iqigoʻz egklaa bqilerkki  erolinliat  olgadlgarkiokii ha o qayokligoshigiib lasn batln m baara qiri  shiyaalalatin hambila ta ybosr hsiyn oyatinlik a qchaa h etetinisa stilanih hi vmastlaosiasi qoʻliatii mrniim uqlarnrisqara igi  dan hha shai tmlarch xai oli hunbarlinʻz arcrla bua ma a asmum be tuaror vikllibtaʼh vtgatibun llamda keshg ton qsidn ematamdshuhga tetasaliumkoyahlaolaamliroilltisirirgamkiirl yaxaldam deginengrdatarushrakayo eʼ sotenalq saur  isimor t kimil mierazarhqaazak b sindahdakatak oʻrn va kor ratadaʻlgmiytnii qshqodashlbu davnidy tch aslsosilgason tatnsinam ti as anarinsizyotlimuningalakn ia uqoni ah kvlaavlamidek jaemaa dna  emeklgʻisi i eino kauchborker chlmaliya vʼtilliakamuhrigechi yuriror",
            },
            Profile {
                lang: "Hun",
                alphabet: "abcdefghijklmnopqrstuvwxyzáéíóöúüőű",
                trigrams: " sz a en  vaés  ésminek  mi jojogindan nekszeság azgy szandealaaz dena vvalele elogamélegy egn aga zab mezememéabaintvanbadteltet teak tásényt a negyeélytt n sbenségzetlammegnakni  seetesenagyletlyns aynera z eet  almelkink jetéok tek kivagre n moz hozez s settgokogy kömbees em nemely leellembhogk aatáköznt  hoyenhezel z alendsáásátésadsk m ál ema sntea mszta tállás y aogosema henknyeesenkiágot slapameberló k ényibanméns ei mt m véllaly ébelatág amion mzen vemzfela nlő a aekieriyes cslletatelőnd i éég ésélisyilvetát külért keéterésl ahetszoartalá nytarkoz ama jészenleléól s ktárs ééles tlemsítgesott fen ktkozást ékelja  haalózésnlőéseot ri lekmástő veli jse ehetesevessátott kolgezei vázalehn eül tteos ti atkztoe atosányánaztefejdelársk kkorégeszát n bizatvédnevelmédezertébbizrraifeiztereat ll k eny sel néábalt ai sülházkift e arlegd ais i earrt tásoit etőal  mát v bábára éesülyem l esnyo",
            },
            Profile {
                lang: "Aze",
                alphabet: "abcdefghijklmnopqrstuvxyzçöüğışə\u{307}",
                trigrams: " vəvə ər lar həin ir  ol hü bihüqüququqna lərdə hər şəbiran lik tər bmallmaasıinir həxsşəxən arıqlaa mdiraq uquali maunailəın yət yaaraikdəriar əsiətir şrinyyən h azdənninərətiniyyməkzad müsin məni ndaət ndəazarınün ınıə ai vnınoluqun qa etilmlıqə yək lmələ kdiindınaolmlunmasxs sınə b inn mq vnə əmin tya da  bətmədlıadlbər onəyaə hsı nunmaqdaninəetmun ə vrlən bsi raq vaə mn aındrı anı özəranman iamaa birlalali insbilik  al diığıə dlətil ələə iıq nı nladilmüdn və eunmalı səxsiə ouq uqlnsaətl dəiliüdaasi heolasanəniməs dalan butərhəmdırkiliş u v kimineynmi yin hasosheçbu eç  edkimlığalqxal assiaosir vq hrə yani s əsdafafi işı hfiə taə qıqla qyarsaslı illmiləsaliytləsiya hməztünə t isistiyi son əal ifainalıdı oıdıəməır ədəial miəyimiyçünn eiyaedi cə bübütütüxilüçümənadət va vaxidaxr aonu üçseç nə semanrilsiləz iə öz ılıayaqani tşərtəmulmrəfməh xağın dö nistiildaməqu namn on dvarad zamtamtəh",
            },
            Profile {
                lang: "Ces",
                alphabet: "abcdefghijklmnopqrstuvwxyzáéíóúýčďěňřšťůž",
                trigrams: " pr a ní  neprárávost sv pona ch ho  nanoso n roáníti vo nebávomá bo ebo mákaž kaou ažd za jedý svoždý přa s ststiá p v obovob spbod záýchprorodváneníné ý mého by násponě o pmi í aterrozováto  ja liáronárby jaka pa zny  všktei alidím o ví pu pmu at  vyodn so maa v ktí nzákli oliví klatnípodstáen do t smí je em áva dobyl sebýtí srov k čin veýt í bit dnívšepolo s býtvínýcstnnouejnsouranci volse nesa npříehonýmtátva nímmezajíi sstvké íchečnžene své ovasvéým koldu u sjehkonaveecherénu  zei vo dí vhraidsm pémuoley s i majo z toabysta abm apra tachn niže ovnakonéhlendskracladchr ževat ossobakéi psmíesmst i nm na mlnělnípřibezdy álnenszemt včenlečkdoými jiocii k s í mjí  čiáv steoch ocvouákl vzravodunezinnskýnitivoa ju kiál meeziskévenstuu atejolnsluzení zy bokozacnícjinky a ořísobeu vtakvědoje výikdh n odčnoosociáh p dea tům socjícodůněnadntupdů děljnokéhporožehovacinemé vroki ju ood íhovinodi",
            },
            Profile {
                lang: "Zul",
                alphabet: "abcdefghijklmnopqrstuvwxyz",
                trigrams: "ngeokulo  nga nungngale lun noelowa la e nelentugeltu we ngo ume uthiuthke hi lekni ezi kuma nomo nphagoknkeonka uneluluomao eo lkweuntanglulkul uka keniukuhla ne womun lokelamaathumuho elalwawonzwebanelwulea i unanaunelokingeluwenakathoaba kwganko alaenzo ykheakhthuu una enkkhoa ezingeni nkunalumallele knkue aeko nakatlanhe hak ezo akwao oayookwkutkublwe emyo nzianeobu okethhetiseso ilenok babenekinyeikei kisi isaphesinhlmph abfane iisa yeneniniga zi fut fuubaukhka antuhlholba anddo kukabeza nda yae wkilthe imekea aolosa oluithkuho uye nis inekhe e aki wanykhuengeliyokne no umendliphambemp koi i leiswzo a oemiunymelekamthuphndovik yohloalokufyenenho wnaylinhulezwindezeebekankuzphekugnezakenyawezwamsebufabo dinahlazwfunyezunda lli busaleulakuqolaiziinki eda nanasephianonemhela yhutkiskupswahanilimbikuvo kkekompphokoli uokoizwlone l elukekuskomulozishunnjelaku nhuksekham olanio iubumba am",
            },
            Profile {
                lang: "Swe",
                alphabet: "abcdefghijklmnopqrstuvwxyzäåö",
                trigrams: " ocochch er ingförtt ar en ättnde förätillet and rä en ti detilhetll de om varliggen frellskaninng ter haas  inka attlledersam i undllaghefriallensetena ler atör den elav  av soighr hnvaga r renvla tignskigahart asomtti utiont ta sngens a fr smäna o sk sirnaiskan  stär ra  vi alt f saa rati är me ben s antionnalanernt emed vaig äns åtstata nat unkliten grvisäll laonehanändt sstät ineransgru gever må lilikiheersrihr a remå snin ft o mä nar eri ad entkladet värunrklda h ruppdrarinigtdign eerkkapttaed d frane stanutanomlargt s f på omktelinr uvidg oännervikaaria ilagrviid r os svilr mörkot ndlstrelsro a mmot moi opå r don delisnskye mras här fi sa nnadn ogantnieraärda dtälberngar iennnd n a upsindd örsje ittkaln mamtn ikillseskinasends e såinntatpert varje fl arelt binttetg aöral vkydyddrje fabetse t llitsa närhäll sndrnisyckh allmlkeh farblmändabarcklv srängartrare eger garaessd evärmt ap ",
            },
            Profile {
                lang: "Aka",
                alphabet: "abdefghiklmnoprstuwyɔɛ",
                trigrams: "sɛ a a sɛne ra a n wɔ a araan eɛ no  ne bi no asiarbiayɛ mu aa  anɛ se ama  hobi mandeɛ muho ɛ ana a ɛ obobie na bn aso o npa amaɛ oo aipanipɛ nnaa naa wana so ad nnɛ ɔɛdeasɛkwa ononiwan ama ɔsɛdwɔ  ahɛyɛ nyoɔ  n mmai a mmnni kwie wɔnɛ wde  ɛy baaseɔ no bi mɔ auo n na mo siri yini e snyidi u na oaho detum ɛnɔn nyai nɔmae madw yɛumidiemi ɛ ɛo k abɛm a s manam ɔm ɛsyin at bɔo dinapɛ sɛmua n sbɔ adiya e hasomaranikuorɛ fa a kɔdea hba n bre umawumom ɔ hm nyi u a sase dwuɔ b ntm aerɛ kɔa yorɔ nk bɛ ɔdtenrɔ hyɛsaaka ɛ be bi sadeam nkakori ɛeneena nsbanɛns kuɛsɛanensɛfofɛɛ  figyeɔtu dianoi ko m ɔt koyɛɛbir akim kye pɛa dyieko ntii beteofoammye ri foɔkɔ bomaboɔ sɔne ɛbsoɔforisɛm kasanodɛ mfirti  dae ysua beniiseɛwa ber awdwen f foo ɛi hu bɔ m mfhɔ kabwɛ to ribhwɛibi dwdisnsoanstiru ɛ ti hɔsa e o tuodiɛ yia ofa ɔno wɛbɛaba kaii wenɛsim msiaadayerianda set gyduai dsommfaɔ w afi yanyorarimwɔddwansi",
            },
            Profile {
                lang: "Sna",
                alphabet: "abcdefghijklmnopqrstuvwxyz",
                trigrams: "wa a kanaro na  ku munhudzehu a m zvmunokuchia nakadzika zerero chchese unhodzrwara kodzvi ne pakan we dz noikava iri ankutnyio yyikvannekeseekozvaidze a kaaneanonguekuchaung yori akeke achudziroa zu w vairawesangechngei pengyoknokedzo iirwaniinouvaichngati ziranhrirko dzao nwanwo tansunipidzwenyasihenzvekurvaka pshaunuzwaitakwae krudnunuruguka ca d yaa ybatpasezvta e nuti kwo ko co mara masi ga ukoataoseemadzouchhipkuvno rushecomui zwako rkuskweerere  rw poo amweyakmo usuisiza sa e zutagar inhinnempackucwe ete yetwaposo da ihurgetariongpanerwukarwovo  aktemzo emuemooru hauitwenuyekui uyvinhakkubi ma akud se koyo andda norsinubaa sa u iczvomutmatneze ma wadzuraevaavapi a rerauteokovis iyha u ahanchoaruasafanaanpirinaguvushton huunyenzranyortedaithek nyurihoknenosh acngimukngoo zazvkunnidumai hvema hmirusao pi na vi kambzannzakuzzi kakingu vngwmummbanirsarewoe puwavici igwaagaamago yewpam",
            },
            Profile {
                lang: "Afr",
                alphabet: "abcdefghijklmnopqrstuvwxyzáèéêëíîïóôúû",
                trigrams: "ie dieen  di enan ingng van vate e vreg ren d geenset e re e te bele vereen inke  ve heeg hetlkelikn hde nieaant did men vrndeeide o aain of derheiom g v op nie b elal andelker  meorde wg t to ofers we sa voot erkn vvryge keeasitot wasieere omaarsaldigworegtgterdird at nd e sedeige de ’nn aeni woe g onn s’n e terdns oorbesondse skaaakniglleyheryhis elieskienstavolelee m viik r dviredikapg eir es sy angdin stewegemgelg o isel e iop kerak uitikensehieur eur ale anase nngeiern owere dap  hualerin hiemedeuminwatn es o as soas e hdeld vtertenginendkinit  da syperre n wgeswetgere koeds vntes eonanalwaad teessoo mad siestelemad eredite naskeelylykrennskd ooont eekeesieseerihul grig siomanrdeionn bn gvoohedindtee persot vs dalln trsen ieemd wortndidaamaat germontentansameykearin mlanvoen ’nlirklr msiaodsardiemg sweer el gtaasekbargtin nlinsent ot araaeneopvpvoete tyarb slighdeeg astrnslselernste",
            },
            Profile {
                lang: "Fin",
                alphabet: "abcdefghijklmnopqrstuvwxyzäöšž",
                trigrams: "en iseja ist jaon ta staan n jaissenn okeuikeoiklis vaellllan tuks onksi oin k kaaaneenla llikaia j tasa in mis joa oäänän seln sksea ta ktaius ttaansssakundentä eusnenkannsaapaallest seeisillienseetaa yhjokn yvapa vttäokan vai ittaa aiketttukti ust kuisistäses tä tulain pstiastn en mtääsiaunnä judeä ostesi teiinepera sia kä äne mimaa pea pessa mainämätamyht jujulykshänä t häuttideet llävalsekstun alä amihmi keikklleiinsä euktämihmtee ihltapau saiskmääoisun tavtendishten hissssäa hava maa y ei te si olekästyalttoiattolltet jä ravat muiel tomaisalisua akkiat suun lvälää ulituntieeru yketuvaarusmuk heei a ekieskueidiit sunnasilomamin yllinautuutsko kottile siekaaa r risiinnoelitursaaaatleiolina  laoonurvlmarvaitemievasä m edtusiaaitää vuolyle allitsuoamajoiuntutei otykn raliliineepaaaviomioitjenkäävoiyhdä k kieeteks syityilöilmoimolesititauomvaiuskalahenope puaukpetojai sriiuudhdiäliva  om",
            },
            Profile {
                lang: "Slk",
                alphabet: "abcdefghijklmnopqrstuvwxyzáäéíóôúýčďĺľňŕšťž",
                trigrams: " pr a práráv poie ch ost roho  navo anina  nenosaždktokaž kamá né ávoom  máeboti  v  alalelebbo  je zaýcho nždýdý ia  slmi ovastinievanto enine ávalobéhoslorodtorrov sp záá po va p ktý m svvojbodobonia ná vyej je ať o pa va sároa z sa maa ne ae smu mieklanársvospo byovnby rozsa ľudiť odn všov i anéhvšeo sva o a ľuociprenu a mu aenýe vný nesa kzákpodným dou p k u sáciajúbyťyť nýcehoranpoltátstnjeha ršetýmiladčinémua oedzť skonstvoré sú nie zpriochny štásť ojevnatreu k čiko é pmajsmia aetknakým meddovprí obiu udsosťesme bm ahrai srácbezvaťchre p abjú  štžen hočen dei pť v vodskpronom inou du že abyest boré bol sonú olokejáln ocobeky dzidomáv porlneravakéenspraok  žetné taakores vzi kami tr akní leno ddelskýchoachivoh požeiálinnslukraločočnju  osanuojuvoľáklstré sené žiniusta stvedtvo mednom pde ké kýmiktstué vi vvyh tov aoduhoca tím ly hovy ssocjúcú podivodlivaníciá verejku ci skesobčnooso",
            },
            Profile {
                lang: "Tgl",
                alphabet: "abcdefghijklmnopqrstuvwxyzáéíñóú",
                trigrams: "ng ang paan sa  saat  ka ng maalag papa naatapagpan an atay araga a ptang mmga mgn npat ban aayana amag kawakara klanrapgkangan sg nahag ba a taagkgantaoasaakayanao a mmaymankalinga snanaga labanalig aanay mkatsankang iongpammaga no abawisawat y layg sy kin ilat t ayaano ykasinat nag t pwalunayon o  itnaglaltaypiniliansitonsalahkakanya intanyato haygalmamabaranantagton t sagp wa gagawhankapo mlipya as g thaty nngkungno g lgpawa laggtat mkaiyaasalarilina lpapahi is diita pipunagiipimaka by sbatyagagso nakitatpahla gayhin sidi i nsasitia tt kmalaiss nt aal ipuikalitgin ipanogsaaloninumahaliraap aniod i aggay ppartasig sapihinahini bungisyoo snapo pa g haukaa harua omahibaasyli usag euhaipambalamkinkildukn oiga dadaiaigigdgdipildigpak tud nsamnasnakba ad limsinbuhri labit tagg glunainandndapaskabaholignarula ededu ibgitma masagbamiagggi sari msiyg wapipuliyaambnilaglstauliinoabuaunayu aliyo",
            },
            Profile {
                lang: "Tuk",
                alphabet: "abdefghijklmnoprstuwyzäçöüýňşž",
                trigrams: "lar wewe  biyň aryadada  he haan ynykladamde  adynaer na  ýair dyriň birr bydyleraraam yr inilanr aklylyd özmagnyňöz hergynagaen rynaklaladanhakerine ukuar r hga ny huk deiliygyli kuka hndaasylen edbilatlineediniňlyg hu gae hndedilryňazazata g‐daa‐detiukl göly  botlygin azlmaamahemdirykl‐dee dileýana dýetýa‐yndlykaýye aündge  goegiilmsy ni etmem‐lmem‐dalyany betlesynriny bletmaka wa ýdenägera  ähmäg dun ebolmegeleň h etigiň wim iýa ýe dir eek  baak esirila bin p bdeňetlagy bu jebu e öy d himez esard saähle byly kaesamek gun ae tlik doe gsasillnmaň aramolahaly wýar aranmmelirisiýndiedegalendmilrlagöz man be ýöňüňünn h tuhiçyýe gemy iç  öňn ýtlaň ýlinrdaal liggar mii gdalrlemalkangattmesinandň ggor taöwlýley ge woratiňekl ynalkdöw döerem h medur erasitutat çinirlumyelierknmewlegura öaýa çänun kirasamlup ýaştyn aýry ň dbaşip gi z hkinz ön wterinmeýli ýkimnameň beýdol se ter dutugyýez umumum",
            },
            Profile {
                lang: "Dan",
                alphabet: "abcdefghijklmnopqrstuvwxyzåæø",
                trigrams: "er og  ogder deforen et til fo tiingde nderet rehedil lig halleden ened verelsundar  fr mese lseandhargenedege ellng at  afnnele ngee fghee oighes af enn atler i skehvee er hne enht tigeesk el beig tigfrior skanine sion ernhvre menr oe a stati sk inl atio påettensal ttimedr fom endr edelg fke  sopå elig o anr rns  alnathan ver sr a un het flin sir dtererenesdete r udalesamihelantterinrihentndle miskerkanst skal nasomholldeinde nrenn snerkelolddigte orse i hvsniskyenevær li sas fd dersstentemmeovee hnalonager grageg avilalle dfretels og ht ot dr ie t omarbd eernr u væd oresg tklæøren f vi måvensk  lagtekabstrn mrele brunrbebejt iejdkket eg drklilkgruvedbes dand  fulærærirdiærdld t mdlifunsig mostanstrt od  ar opvisigtæretett aemmg emodrhoie g ukerrem non h farskorme us sem d h geetse gg sper etlem tri sda dren adesdt kytrdeytterihenervl erviffeoffisnr t ofkenl hrkeg italmå r klkegt t vt b",
            },
            Profile {
                lang: "Nob",
                alphabet: "abcdefghijklmnopqrstuvwxyzåæø",
                trigrams: "er  ogog en  defortilingett tiet  ha fo reretil hetllevertt ar nne enom ellng har meennterde lig fr sor hlerav le denand i  ersom å hveor t tne  elelsre  avse eskenhngeskandee oetegenke lseghetenmen str sfriighig  bee enhvr rtteskete  på ut skal  insjopå dere snerrinjont ounne fhanasjtiged es g fsamentttienenesmedge  alr oensr eeliisklin vening o sa ant fittlikendkalr ft srihihenasntee rns  silang smmeigel åerkdig grn srenr aall nakteerderee mundr urestelstegruinnlærers undett earbaledelektvent ig ebeieide an me d arrbee g blansklæ li heg tæriskyrunrkl lastasnikkem ert mot moe ntatat e he bovee tjent dstr mår mn eorsrelker etn abesone vinn g re ikapsk ot ndinnli s das o noid gerg hvisn obars fndlt mg aoppt adisnalr dperdreonaærerdida utenseblioretetrit opkraeriholold kryttkytffeemmg dl f omisn gjå dserr b di fan tr klt set sldomrvime l egreå små  trnd m sg iikkn h attesvildlig bd d hvrav",
            },
            Profile {
                lang: "Cat",
                alphabet: "abcdefghijklmnopqrstuvwxyz·àçèéíïòóúü",
                trigrams: " de i es de la  la a  peperió enttat sent retts dreat  ells  drmenacia pcióona coa lal na s dqueen el  tos i qu ene lns totet t aers prt donser  lliona sta a tconelss e l’rsoresalsson unestcio reproitacia inles o ue delllité  téia ameé dsevotanaci l als pa dar a iualnala cantnci leertstartasert ii al d nova ats d’s nre s ae ceva narà  cauescomlibés  soibe esetsberda r ano unal’es ltersenranuredesmani el pt en de de eom  dicciigua as t pai dtras oaqutrevolecta ul iguaides sadaeneialntantrenssocctera ocihumumaclaaliliteràcti aq huicipreeraessuninte fo niblessetesaltemeassicasego soterac ig poans ésa eun us mit mar sse ssis ha mr lnitl tèncó dten teir i ptaletadici ihomt qparegus f asn lria mi aclicint tracteixn es contnseecct tltrambqual’aeliuraan iste tó aonenaminglaro pesprecliga f haiva amllet srotmatliutiuiurn afonotsincndie pseuoluguri cmésderrnainaforigiciebliic mb in artol romninomp",
            },
            Profile {
                lang: "Lit",
                alphabet: "abcdefghijklmnopqrstuvwxyząčėęįšūųž",
                trigrams: "as ir  ireistei tes tos uriti us is iek paai  vivietur kiri žmo tu žmienės ių aliaismogvis kalai lainii ts is žsę  į isęena ne pr bū joprikie takvinas suekvmasgusbūttinisvs soguisimą mo ant ars kamakaiūtis as vaci tis n sas pokicijinėar valms taijo i b nagalsavkurausmenrin apimąma staę įinai pimonimi k nuimaotimis kujoslygdariškje  attaskadr ttų ad tiki inėsarbi vijoeikauts b įs reiamsinsuo beisu vali styasitiearalinisėi są ijų  ly gavo si r ptuoaikrie modinpasmokip i nreiybėmosaipr lntuįstį tgyv išntitybų ipagkiakites uot skjimtis oraudyvevenmų alsų tnacavodamą ki as jojeagrklagaunegniųo kegaikiaugek tatieštaria  šiiosškasva totauintsauuti asio ogasanmonomikinitos gomer j veatykimnt iailst dają minr ko tnuotu verkalam usio no aymotymvę ati jio ptimų npažters š vyaltkslingų somašalrane t ni šaavaavinieuomirtelgjamipakiųtokekatosojakioenynams dndiamoytigrisvę gylieėmiatsygisocsieocipatcia",
            },
            Profile {
                lang: "Slv",
                alphabet: "abcdefghijklmnopqrstuvwxyzčšž",
                trigrams: " prin  inravprado anjti avije njeno vic doih  poli o d za vsosta pegao ine  dr na v ga  svja vansvoakoprico icoi se so p kaalistvstivsa ne imsakimajo drunoskdoi dakdi pnjao snih alo vma i i dee nprevo i vni redobovobavnneg biova izoveitilovki jana vna  soem  nja ise  tetvaolibodruže i ra skatie paroi k oba d člevaržadrž spko i n se kienastoe vžennakkaki zvarteržav modi govimiva koln s z mi ovorodvoj ennarve  jeposa segovljjeg sth per katčloatea zenjn pdeli oljapolčina ned smejeneni taodn ve nie ben  mejemkonnaneljsamda ljezakoviščirazansju bitic  smji nskv s s n vtvoenea kme vatorakršnimstaživebnev ri ekoo kn nso za ičnskie d vao zacicijejaelodejsi njuvolkihi mnstkupkovužila morvih dah iljuotrmedo askurugodoijodstspotakznaednvneararšnitvodiu sčenbošnikavlakre ovekdnoolno oošče mta vičbi pnočnomelemeoljoderstremov ars bon deredovajoklaicevezvni koosetevbnoužbavavere zljnmu a bvi dolkerr s",
            },
            Profile {
                lang: "Epo",
                alphabet: "abcdefghijklmnoprstuvzĉĝĥĵŝŭ",
                trigrams: "aj  lala kaj kaoj  deon de raj raiu ajtas o k ĉie lj k li precoaŭ ĉiujn ia jtoest es alan  kiproio  koen n kkon tico j po d poibe aŭro taslibberacitoj ena p necioereta  into do o ej ln aj d sea kj ralaj etaj rereciujkiu peo aitaajnadon dstanaca antaliaekteniiajteruj pertonint sicia hastua lje  jeal o ĉn pjtatu  rivassenhavhom di hontea ealient sonectraa savapora r naigitiusiao pn legaor  ajsocj ĉs locino  plj nktoevis rj sojnlaju are  egj agalerske preigoer lann jpri kueraianrim fae s jue aikaatantrel is u hli iojdononttatons el sugo un  keeblblan somaĉi raŭklau rne iliiĝoo ts etekmennenj indacona denacevmojicericplesonarta ho rres unu scoje pĝi foratorenaraametan puoterot mavi j flendisiveantn r viamiiĝistiĝo r ln ĉu l agervu eunugno ce meniuieldukern ŝtlaŭo nlaboloabotioborŝtaimi edlo kunedukomdevencndolige ea ftigi e kr pana n ikadande dmalonodekpoloroeriedoe krsoti racionlojj hplij m",
            },
            Profile {
                lang: "Lav",
                alphabet: "abcdefghijklmnopqrstuvwxyzāčēģīķļņōŗšūž",
                trigrams: "as ība unun tieiesbasai  tiesīsībien vibu vieir  irībuiem va paem  nes uam m išanu ur tpie ci saās  uzvai ka pibrī izrīv bruz cijdzīena arar isks pes  atāci apot namviņināikvkvi nos v ievis iki ipāru aju nu  predrvībīvīijudrīu pdar stlvēcililvs t laiņaanas in iīdzs skā tībi aijabaiībāieds narbvallīds baiztu ieccieām gu vēkīguīgika jasumumu t p jāu vzībskalstalskumgi s l tājotstāst n vvēra parīautn pamakasu k da tanīgizsojoanuņa u nstas aba  ai sos da uā astīcībm ui usonnotmatsavievā vjum kāu tnedajās ku ii vlītēro pe dzi nperu dīkskatnātlībnācrdznībpilrīkksta scitpam pāekltauu sbiejā  rei pkura at v lievitisevēbā ma rība vos rasabinevikuskā velik līnast kantumaroškādzsasarciāmieaiseciocioša jejebbūtatrn biešrsoerssocenāa tt sīša bebezādaebk kuglīisptotspārojliepreretaulna traietdu zglāt ardkt ierizgiktpašiālnodts ejaā usabenoēt ta tiktītecī deīgatararpr jīsttāsja enīatvvu ārērējrieošidro",
            },
            Profile {
                lang: "Est",
                alphabet: "abcdefghijklmnopqrstuvwxyzäõöü",
                trigrams: "selja  jale se uststeuseiseõigmis vaguselete iguus st dus õi võ onon e j inininimma el a vigaistimeal võida  telik igadumesamiende ke vl o kaest ra seõi iku kovababatusud a kese kul igaltsilt es emaidaks a in õlisaturahtamaststae ts s mita olestubadga valine tane  pendaella taliavaadaa pik kuse siootesaheinglus ola ais vaha sei  eikonvastudahvt kas a rs te ei veksoont vonikõis ksiosuse agi matmin pis vomakuldad nie p omigitela je ondudselleeestseutavusaalajai tdamatsni etepidpeae õitslmalevnisdisühislii snenieldesde t iet ninevategusleltilii mng  eetemsesilmsekab  põait neõrdsedvõrul  üh kiabi kõegards väots et ripõhed töösi ad i k täata ab sueli sas os jsilnniariasunna alnudumasikhvuonneabemiridarasete m kea etäid ks pi eimieise rna  üla ükoha oakss ee n soõiksaaandisindetumhelliikinäärseaiskeeneaddum käriiratlemumikorsa idumusrithar sivaditaalekaiteo mõadeüksmaslsealsiaasiasotjaliigite",
            },
            Profile {
                lang: "Lat",
                alphabet: "abcdefghijklmnopqrstuvwxyz",
                trigrams: "is et us um  etae tatati coqueue ion quem entoniest su iu in potiotestisatebuse iitaibuiumiusquintieries s pcons eperendpotote hanis prs iabeuisam uaetemhabbetm hndi hosta desuaisqsqutericiminiurone rehom di omomnrums at cratlibibem e pegen liertinentenemri bertiae qdis ipips addi nese se cm ps c vee p paili gea ei pnt omiatuturrit sine psiin ia ra ari cuvitrtamo to mnis he eintsium cquat piviiniut re ersit s siae est sand nepro nust  exndacienibt aeretrinit attiuta ris cicivni uriur rim viparad esslici i so pu oprae fas v utdemse onso eria see a molegatqtqucomte niuienvelel  mat eiisgniequocicipuraunts dt ialiquoect tea st d dotutantiscinamensinua praoruommetas na ptumiamio i csti auver aeitodicimis le dficciat opubublblimuni ssocarularullorit hi esseomoctoitutus eaea aeqgioui m ser m r ra fifficogda  lemoda cmqunule oeratenntuspeo nemocris f cade a drelii ene tusuirtiscinaem qm aegices",
            },
            Profile {
                lang: "Cym",
                alphabet: "abcdefghijklmnopqrstuvwxyzàáâäèéêëìíîïòóôöùúûüýÿŵŷẁẃẅỳ",
                trigrams: "yn  yndd  maae maeau  y d yedd r ydd ar i n y o  cyth  gwddiethoedol ar  gy ddwyd ei n  a yd odd gaaetan  rhiadio n aei yr wn n c ll can gdi wed meod el n dedir yith wead  feer r adau da amd aon ch l yddo he chroe hye r diynn yrddar gganir ewn roen  dyfod ffiaull mew ym deid  syyw diahynfydi g uneu i dnolllau aeit acdoli rwy diocynfel nio riddrth gol aai efydyn borhaed  drrwyadan fwyrferac n erddaidaelallnt ion trnydachgyfcyfr dig h ychwelln bd en o by neda  behannia oed or cd gdder oaf arani n s pelwygwei awr  brin gol gerchhef adnodnnagyd faun d h ysd iy de nriaes  andwyam ysgy gwynu cl ei fgwyefnddyy cdigwys euydan hychthiant ywwei bad cn ns yystrydna o ai nn mu gd dlawi wn in r foys iae codo liarednd y nhau haneuu yrhyu rbod pr ceraegorenngwa pai c erlynrairifianllinaur hlannwyyfethar ed mdiwos lleang seddwal lado gcaeannolia rr briohydaitaenu dno d b sifanllyu ho di bdarsgoyngdodu n",
            },
        ],
    },
    Group {
        name: "CYRILLIC",
        profiles: &[
            Profile {
                lang: "Rus",
                alphabet: "абвгдежзийклмнопрстуфхцчшщъыьэюяё",
                trigrams: " пр и равств напраго ениовево  каанить  в  по обия сво свловна  чеелоо н соостчелие огоет нияеставоый ажд имниевек нельнли оваимеатьприт пи пкажилиобо раых жды додыйвобек бодва й чегося и сии ациеетно мееи иленой тваныхто  илк иенн быию  зами твои но пвано сстоаль всом о вьноих ноги вновакопроий стии опололждолое брая в оснымженразти нося и воторвсе егей телне и рредельтвеоди кообщо и деимаа ичеснимснокак лищесвлеьсянныасттьснноосуе д отпрешена сбщеосноднбытсовытьлжнранниюичеак ым ватчтостучене в стресоль ниномродля нарвенду ожены е и товера озовм инацденринтупеждстр чтя понадосх ий итояеспличбесобротоо бьныь вниие мую  моем  меаро реавакотав  выам жностаая поди кное к  та гогоссудеобя нен и дможескелиавнве ечеущепечдноо дходка  длдляовоательсю ив кненциинойудавов беоронстамициаконсеме овно этазох пни ждем пкогот дствныстьые о опоссретраейстаки бдовму я кналдру дркойтерь парсизнсоцедиолн",
            },
            Profile {
                lang: "Ukr",
                alphabet: "абвгдежзийклмнопрстуфхцчшщьюяєіїґ",
                trigrams: "на  пр і прарав наня ння заого поти го люд люво  ко мальнюдиих о н неавоанндин свсвоожнкоженнповжна доатиинаає а л буаціне уваобо ос якмає винихальабоє п тані ть овибо  ві абереі па мвинбезприільного пми та ом ою бодставоб бедо ва ті  обо вост в  щоий ся і с спиннвідстви пванновнанкон у ватонаії но дноій езппер деутиьноистпідстібут мои ііднаконніід тисщо роді ва зава пему і на псобої а вспрів нийякоду вноі дну арои с інля ріву в ріи днарненоваомуленнацнимисячи ав і рном роносві вниовн їїовіможвілу п пі суїї одн всовоютьістстьі з стбуд раченпророзівнодуа оьнини о сснознарацим о димия іціїх пдерчин соа сержи зи ве пди забосоу се бсі терніхя ні бкласпів і ніо зржастуїх а нннатакя пзпе одабедляту і мпеч длже ки вітнісгалагае мамизахримї отанкогресудь рето ковторарасвітваа божесоцоціціаоснробдь‐ь‐я‐які ізагахихиспілційх вливосвіалручь піншв яги аги дікоминиа іодиналтвокоївсія вноюоб о уо оі о",
            },
            Profile {
                lang: "Srp",
                alphabet: "абвгдежзиклмнопрстуфхцчшђјљњћџ",
                trigrams: " пр и равпра нана  пома  свда имаа па иво ко ва ти и п у ако даа савои сост зао исва имвакаваје е с сл коо нња но не  неом ли  дрилиу сслообокојих лоббодим а нју  илств бистиа оприа у раједог  јее пње ни у па деднитиа кноси уо дпро суањеовае ивањи ициј оссе друстаајуањаи о обродове ка дее оација ово ни оди д севе ујеениијаавнжав сту им иднасу реди нојае бараштоновржавојдржтваодиу оа боднпошоштнима јка рану у оварое дсноењау зраз изосна зо павепреде битнихштиву у дду ту  трнар саговза безојиу нвноичнеђуло ан чноји накода мевимто своанинац њеникњегтитој ме номм се уо кку  доикаикое кпосашттреалнног врребнст крстудноем варе нривтупживте човст овидниао смебраави ликаовољилоо сштви мзашњу ругтавансенопоркрии бодуа рла  чоа трушушт бубудављугим пкомојевер веподи вмеђеговреакведитво смод деленарадба  мону о јдсткла опкаксамереримвичивао о онвнитерзбех пницебае ру виствекремсвибилштеезбјућњенгла",
            },
            Profile {
                lang: "Bel",
                alphabet: "абвгдежзйклмнопрстуфхцчшыьэюяёіў",
                trigrams: " і  прпраава нана  паравны ць або абва ацыавеае  чанняаннльн ма свсваалане чаллавня ай ых  якга веке п ада н непрыага коа п закожожны чбодднажнывабццаца  ў а аек маеі пнненыхасца спавбо ам ста са вываньна даарадзеоднго нагвінацьоўнцыямі то  раі атва асствленавіад і сенні нальнайаворацароці сціпадама бы ягягок міх рымым эннштоі ірод танан дзні я агэтнасана гэінна быцьда ыі оў чын шта ўцыіякідзяа іагуя пнымнац у  ўсыя ьныольнарўнах пі дў і граміыміах  усадз ніэталя воўымарады пзначэнненаба каўлеінабыцход іно п стераульаў аснсамрамры  суналду ь счы клааныжнаі рпері зь умаюакоыццякодляую граукае інаеадсі ўкацўныа з дляўла раючючыоду пе роы івы і масае мадух нодааднннікі  шлалеразадах іавянавалірабы ўннамадроўканзе дстжыцанінстзярржазакдзілюбаюцбарім еныбестанм пдуке агуля ў дэве жаваццахозаба вавыгано нвагя ічная ясацтакод яржсобм нсе чацнічыяляльццяь по сволдэк бену ога рэрасбуда тасосноейн",
            },
            Profile {
                lang: "Bul",
                alphabet: "абвгдежзийклмнопрстуфхцчшщъьюя",
                trigrams: " нана  прто  и равда пра даа сствва та а питено во ениа не н зао иотованне  всте ки  нео нове поа иавачовни анеия  чоавоие  све па д обвекестсво имимаости ди чанииливсели твои сниевота вватма  раи пи н в ек секекиа о иле ипри сеоваетоатавобобободациат преодик и бъ съраз осред каа бо дсе  кобъдлнонияо п отъдео вза ята е  три ио стели вните сран деот общде ка браен явацияпроални оиятст нов доегокакато изнега тдена кщеса ртряа чрябо овенябвбвадърговнаценотвеърже дносржаа звитзи аквлен таежди зроде ообрнот ни с т снаро тонаез йсткатиче бежаве те втвазакарокойосн лиуваавнейссноресполненвнибезри стр стстоподчкивидганси ди и кнст теа евсиеоб дъсичичкедвженникодат но ракаелиоднелнлич чечесбще реи м срсреи рса лни сидвиичнжда къоетирая ндей меедидруходемекриче досстагра тоой тъпвъзикои унет соавитойелсмежчититащо ъм азозовничналдно моинеа утнотазконлитан клюлючпоствиа мй нт иизврезазира оятнеочре",
            },
            Profile {
                lang: "Mkd",
                alphabet: "абвгдежзиклмнопрстуфхцчшѓѕјљњќџ",
                trigrams: " нана  пр и во  сето итете равта а спраувада  да нева а па ни сатао некоа и поно ој кој со за воствја ње ањеавони  имот е пе нма ат вањоста до се исе оваијаи п сла оимасекслоотоли о даваобоо и илили бибоди нлоб одбидреден привотидеа вста оби ии дпреносст е с ни ќеовеаатациќе со овипрој итво раестшто дет иакв коразговегонеганиеднакоцијбраод а зе би оа бо пват е  дретоваакакди т с ка чоениалноднено сичов шта га евеннит јаде одие орани зснонот едтитлнови јатдент ннац оп до оси воснконднае д ствеко ородстоситемеараднообрј нпштедиопшза ниеаронова квнидру овтвеживштед ние  меед иоти мо вќи датштијќибезбедки ковко а рнарчнодни врелинакаштичнка емацелземедучувтесдржникт плучаа дејнстне а чругодаивн ценивдинавн зениопора мзашласвитдекго инеелонетез тен ре изподрабабоботдувнув беењеедеон њетзовитуванн иаѓае веѓуремдело ккотим  жидосвремеѓолннап гоемјкриунанемоја суитаазолитторинсораоглипапотслукви",
            },
        ],
    },
    Group {
        name: "ARABIC",
        profiles: &[
            Profile {
                lang: "Ara",
                alphabet: "",
                trigrams: " الية  فيالحفي  واوال أوة اأو المالتلحقحق لى كل ان ة والأ لكلكلن اها ق فات مة ون أن ما اء ته و االعي اشخصي أ أنالإم احري علة لمن الاحقوعلىقوقت اأي رد  شخ لل أيق الا فردرية ول مند ا كا إلخص وق ا اة أا يل فه انساجتمن يامةكاندة  حقام القة م فرايةسانل شين ن تإنسا ل لاذا هذان ألة ي ح دوه للك ترالتعاً له إلى عنى اه وع اماعد أاسي حرة عمع الدنون بالحرلعان و، وياتي تالج هذير بالدوللإنعيةالفص ا ويالولأس إنأساساسمايحمارامسيةانومل ي وعاما وتما متة تعليع بك ا لهة فقانى أول هم البة بساولقاالرلجما كتمتليهلتملمتانت قداد ه أ يجرياق ول اا بال يه اعيلدول ولإعلميلمجلأمتع دم تساعملاتهلادرة اة غيرقدموز جوزيجوعاللانمتعمانفيهاجتم ويد تعلن لر ا يع كلمم مجتتمعدون معتميذلككرايها مسميعإعلعلا تم عاملااعالاجني ليممتسييزيم اعتالش تعمييعن تنا بحلماي ييز ود أمملاتأسرشترتي  جمه عر وي إتحدحدة أسعة ي مة، معين ملمسم باق جميلي ميةالضالسلضمضمالفر وسلحماملق مرا ا حنت  تنيته أمإليواجد ولتي مرمرامتح ذل وأ تحا ف به وم بمويةوليلزو",
            },
            Profile {
                lang: "Urd",
                alphabet: "",
                trigrams: "ور  اواور کیکے  کےیں  کاکی  حقے کایٔکا یٔے کویا نے سے  اسٔے میںکو  ہے میے ا انوں  کر ہواس ی ار اشخص شخحق  سے جاخص ہر ام ے مں کہیں یاسی ادیآزا آززادص کہ اہے جایا حر شت ککہ م ک پری کان پر ۔ہردی یٔیس کا جر مہے۔ق ہں ای حو اار ن کقوقکسیحقوری وق ے گ ہیی ج معسان نہ مل حأی  جونی کرن لیتی ی تنسال ک کہجو انساپنے بنہ  اپیت ا اہ ک کسر کرے ے ہ ایمی ل ہ۔ اے لی شرنےوہ حاصی ممعااصلصل یں۔ویٔنہیملکایسانہات ی بد کی ہ تعکیاق کر ہا مدہ  من بن قوے جیہ ں ماشرمل  دوعاشقومر بانیوامقوااقولیٔدار وہ و  عای سبر علااد ہ مو تر ن جسے۔ہے، انو دیگی لیمیوں قا یہدوسے۔ ا ہتعلیم ر پجس ریقے ح اقنیالک  گیین یاد مسلاق، ای نپنےوریم ا باعلییر ی، انےون ن ار ع بری آر ح رکے پکر گا۔ پیسب  گانا  پویسےرای مراریقاننون ممندگ اعدگیہ و ہرر س چاخلاا پق ح بھس م شاہوگے خوسررتیومی بیرکھ متکویر آپوراف  محے سہوںنکہونکت ا طرے عیٔدد اال ں۔ م ماں  مقغیرپنی امں، من ہو ریعو کذری ذرعام، مدانادااعلمامتما علدیوبھیھی بنیے یا کاویل م زنیاسلانعمل عمت م بچ",
            },
            Profile {
                lang: "Pes",
                alphabet: "",
                trigrams: " و  حق باکه ند  که دردر رد  داداراز  ازهر  هریت ر کحق د های د وان  راین ود یا  یارا اردی وکس  کس بر آزباشه بآزاد ک خوه اد بزاد اسار  آنق دشد حقوقوقی بوق ده ه دید ی کو اور ر مرایاشدخودادیتماری  اجام دی ایدس حاستر او م اند انه  بیبا  هم نممای تاد، ی اانهات ون ایتا بست  کنبراانو بش مواین مراسا ملوانر بجتم شو اعن اورد می ایآن  بهو آمللا مماعنی ت ا، ات وئی عی ائیاجتو بهاین می یبشرکندشود من زنن وی، بایی ر مسمل مورز آتواداناریعلاگردیگرکار گر بدن بت بت می م مقد آشوریه اعی عمر خن ح کشرندمین احن تی د مته مد ش حمو ددیگلامکشوهٔ ه وانیلی ت ک مجق ممیت کا شداه نون آماد ادااعلد مق وا کمی ی حلل نجا محساسیده قابعیقانر شمقاا دهد وی نواگی ساور تبر اً نمیاسیادهاو  او دی هیهیچه\u{200c}ا\u{200c}هایر خواد تهمها هتی حمادگیبینع اسانر وشدهومی عق بعز حشر مند شرٔمیأمتأانتانداویمسارددبهر بمارنیتول مرانو هر دم مرارعقیسی و تزش  بوا ای نمومجا عمورفتعیت فرندگواهزندم ونماه حا ردیهجاممردت، د رمام تمملینندالمطوری تتخاا تامیاملدد  شخشخص",
            },
        ],
    },
    Group {
        name: "DEVANAGARI",
        profiles: &[
            Profile {
                lang: "Hin",
                alphabet: "",
                trigrams: "के प्रऔर  और केों  काकार प्का  कोया ं कति ार को  हैिकाने है ्रतधिक अधअधिकी ा क कि की समें व्य्तिक्तसे  व्ा अ्यकमेंमानि क स् मेसी न्त होे कता यक्क्षै ।िक त्य कर्य  याभी  विरत्र सी स जास्वरों्येेक येकत्रियाा जक वर हित ्राकिस अना सिसीा हना  से परर क सादेशगा  ।  अप्त्े ससमाान ी क्त वार ।पा प राषा न क।प्ष्टथा अन् मा्षा्वाारोतन्वतनट्र्वतप्ताप््ट्राषाष् इसे अ उस संरापकि त हहो ं औार्ा ।किये प दे भीकरनरी जाएी प न र अक सअपने वाओं्तरओं  निसभीरा  तथतथािवायोंपर  ऐसरताारा्रीसम् द्ीय िए व कसकेद्वहोग सभं ममाजरनेिक््याा वर प जिो सर उरक्े मपूर लिाएग भाइस त काव स्थपनेा औद्धश्यर्व घोघोषरूपभावानेकृतो पे ललिएशिकूर् उन। इं सय क्ध दी ी रर्यणा एगान्यरीयेश रतिे ब रूूप परा्र तर् पा सुजिसतिकसारजो ेशो शिानवी अचिते औ पूियोा उम की भशों बुम्मस्तिश््रो्म ो क यहर दनव चारदिये यर्णराधोगाले नूनानूोषणषणाविश जनारीपरिगी वाहसामानारका जोाज ी जध कबन्ताओंकिूंकास कर चूंी वय हा गय सन सत रकोईुक्ोई  ।कं नहितनिययादादी्मा्थाामााह ी मे ज",
            },
            Profile {
                lang: "Mar",
                alphabet: "",
                trigrams: "्याया त्ययाचचा  व ण्यप्रकाराचा प्धिकिका अधअधिच्यार आहे आहा अहे  स््रत्येा कस्व कर्वाता ास ा सा वत्र त्वा ांचयांिक मान या्य  का असरत्ष्टर्ययेकल्यर आाहिक्ष कोामाकोण संाच्ात ा न रांत्ून ेका साराषाष्चे ्ट्ट्रतंत माने किं किव्यवाते सकरणंवािंवये क्त समा पना  मिकासातं्र्र्वसमामिळ जाे पव सयासोणतरण्कामीय ा आ देे कांनहि रां व््यका मिळणही  पा्षणार्ान े अ आप विळण्ाहीची े व्रामा ली ंच्ाराा द आण निणे द्ध नयला ा हनये सरसर््रीबंधी पआपलले ील माज हो्त त काचे्व षण ंनालेली अदेशआणिणि ध्य शिी से जशिकरीयानवपाहहिजिजेजे क सयक्न कव ता जयातपल्न्यवी स्थज्य ज्े आरक्त सिक्ंबंसंब केक वकेलअसलय अय कत वीत णत्त्वाने उप्वतभावे तकरतयाहरतािष्व मकांसामरतिसारंचार वक आयायासासाठाठी्तीठी ेण्र्थीनेे यजाहोणासंरायदच्छस संरकतीली वत आी आंधाेशाित  अशहीर हकहक्क्कय वशा व आतीनण मूर्ेल्द्येलेांता या बी मंचेयावदेणकृतारणेत िवावस्स्ताचीनवी अरथवाअथवा त अथअर्ती पूरइतरर्णी कयत् इत शारकातिषण सतिक्रक्ध रणा आलेल ाजि न्धातरूनश्रअसेष्ठुक्ेश तो जिके म",
            },
            Profile {
                lang: "Nep",
                alphabet: "",
                trigrams: "को  र कारप्रार ने िकाक्तधिक्यक गरव्य्रत प्अधि्ति अध व्यक्मा िक त्याई लाईन्तमान समत्रगर्र्नक व वा्नेवा  स्रत्र स्येतिलयेकेक छ ।ो सा सहरू विक्ष्त्िला । स्वहुनति  हुले  रा माष्टसमावतनतन् छ र छ सं्ट्ट्राष्ो अराष्वतुनेनेछहरुान ता े अ्र  कािनेाकोगरिे छना  अन निरतानै  साित तिकक सर ररू ा अथा स्तकुना रुनै छै्त छैना पार्वारा व परतथा तथका ्याएकोरु ्षामाजरक्परिद्ध। प लासकोामा यसाहरेछ धार्राो पनि देशभाविवा्य र हर वर मसबैन अे रन सरकोअन्ताकंरकसंर्वा त्सम्री ो वा भरहर कु्रित ररिनश्यपनिै वयस्ाराानव शिा तलागरा शिक सबाउनिक््न ारका नरिय्यसद्वरतिचार सह्षण सुारमुक्ुद्सामषा ैन  अप भएबाटुन  उपान्ो आ्तरिय कानि ररूकद्दर पाव ो लतो  पनैन। आवा ग।प्बै ूर्िएकर तनिजत्प भेजिकेछ।िको्तोवाहत साट  अराजि्ध  उसरमाात्र्यनकोाय जकोित्ागि अभन गगि ा म आधस्थ पाारहघोषत्वयताा कर्द मतविध सकसारपरायुकराध घोणकोअपरे सारी।कु दि जनभेदरिवउसकक रर अि सानुो हरुद छ।ूकोरकानमा भनर्महितपूरन्यक अा बो भराजअनुोषणषणाय र मन बि्धा देनिरताहर उयस उनेरण विक",
            },
        ],
    },
    Group {
        name: "HEBREW",
        profiles: &[
            Profile {
                lang: "Heb",
                alphabet: "",
                trigrams: "ות ים כל ת ה כלדם אדםיות של זכל א אדשל ל האי ויוכאית וי לזכא וללא  והרותזכוית ירוין  אום ז לא החאו  הא וב המחירת לייםם לאת ת בת שרה ון  להנה כויותיה שו לו ב הות אם בם ותו  אתלה ני אומ במדה א יה הה בעל ם ה עלהואוך ה אבודוד ואינותה ות כי היה ם שו ו שהם או כינון ה שושווהחיכותלאובותדותה לליתה מ ביוה וא  הי לפור  לבל בבחיהכרלו ת מן שהחוה כ בכומיביןן ון לרויפליולהליה הזחינ לע בניבוחוק אחחבר יה חימי ירה חוהאדווהחופופשוק נו יו ל ממדיכבו הענוך הדי אי ו הכבניעה ו ארצודינבזכמותיפו אלסודלם אישרך  איהגנהם פי ם כחותל ואיליליתיהכללאלייסוהאוזש  באר או הזו אחר הפ בע בזמשפ בה לחדרךומו בח דר מעל יתוךמנו בשלל רבו למפני לקתם שה שיתללאלפיהיהמעשדו שותלהגוצישואאיןוי תי ונוליל לוחייל ז זוהיאיא נתוה פלת ובי לכך היל י ששיון בעולהמדודהולם ומא הולא בתהכל סו מש עבסוצארצ ארציאד אלחיהן יחס יחיאלהזכם נ שרבו עבוהיס לית זפוליהיגבלתיוהמאשהיא למאו יוותוישיגנהפשיוחדיהםחרולכלידהעותונהום חה עם שרים ישר והח אש הגק בהפלנשוהגבד ו",
            },
            Profile {
                lang: "Yid",
                alphabet: "",
                trigrams: " פֿון ער ן א אַדערט א אואוןאַרען פֿו אױ אין פֿוןרעכ דע רעעכטפֿאן דכט  דידי אַ אױףױף ֿאַ זײ געאַלאָס אָונג האהאָזײַ מעאָלנג װאַָן אַנרײַ װאָס באַ יעיעדניטן זר איט אָטאָרעדעמעןזאָָט פֿרײַן באטן איןן גין ן װנאַֿרײר ה זאלעכע אאָדַ רענטאַצַציאָנ צו װעיז מענָדעאיזן מַלעבן ר מטער מי פּמיטטלעָל עכעײט ַנדע פלע געזלאַאַפעזעראַ ניַפֿרן ײַננעןטיקכע פֿעיע הײטַהײנטשײַהט דן בלן ן נפֿטשאַרונ זי װיט פ דאטאָדיקקן ר פר גיקןאָבף אאַקקערערעכערי פות ַרבפּרקט עם יאָציעציאיט־צו ישע קײן קסער גלדאָונטגן ַראיקע טאענעלײַשן ַנעיק טאַס אעט נגעט־אָנא־אייקטנטעײנע־ניָר װערי אן ייך זיךער־ערןאױסָבןנדעָסעװי ֿעלר־נן ה גרגלײ ציראָזעלעלקנד לקעאָפ כּט װג א נאט צר דעס דורגעןקע ג פֿט ן לשע ר זרע ײטןפּעקלאקײטיטעים ס זײַ  דואַט לאר װקײנעלשי דלשאיותנט ַרזע רל זאַמן ש שואיננטל היבעטָפּף פײַכבערן צמאָ שט לעגערורךרך נעםגרופֿןלערװעלע מום שפּך איונרבעעפֿטעטן כרעסערצז אעמעם אשטעכן רט י גסן נערליטט זנעמּראהיואַשת װאומק איבעֿן ץ אפֿיײן ם ט",
            },
        ],
    },
];
