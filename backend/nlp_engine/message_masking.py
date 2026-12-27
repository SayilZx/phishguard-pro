"""
backend/nlp_engine/message_masking.py
=====================================
Prepares a message for a model that was trained on masked email.

    from backend.nlp_engine.message_masking import masked_and_removed

    masked_and_removed("Dear Anna, pay 40 at https://example.com")
    # 'Dear , pay at'

``mask_email`` hides links, addresses, numbers, dates, placeholders and names.
``remove_masks`` then takes the masks out, so that their number or place cannot give
a message away.  Training and the app must do exactly the same: a score for text
prepared in another way means nothing.  tests/test_message_masking.py compares this
module with the text that scripts/build_message_dataset.py reads from an email.

Masking lowers the amount of personal detail.  It does not find every name.

FIRST_NAMES was written for this project from general knowledge.  It was not copied
from a word list or a dataset, and it has the licence of the project (MIT).  The list
/usr/share/dict/propernames is not used: it states no licence, and servers may lack it.
First names that are also everyday words or months are left out on purpose.
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from pathlib import Path

from backend.nlp_engine.preprocessor import clean_text

MASK = "\ue000"
READ_CHARS = 20000       # read from one message before masking
KEEP_CHARS = 4000        # kept after masking; the model reads less than this
LONGEST_WORD = 150       # a longer run without a space is a link or code, and is masked whole

FIRST_NAMES = frozenset("""
aaron abbas abby abdul abdullah abel abena abigail abraham ada adaeze adam adama adebayo adel adele
aditi aditya adnan adrian adriana adrienne agata agatha agnes agnieszka ahmad ahmed ahmet aicha
aidan aileen aimee aisha ajay akash akemi akin akira akosua alain alan alana alba albert alberto
alden aldo alec alejandra alejandro aleksandar aleksandra alessandra alessandro alessia alessio
alex alexander alexandra alexandre alexandria alexandru alexei alexey alexia alexis alfie alfonso
alfred alfredo ali alice alicia alina alisa alison alistair aliyah allan allegra allen allison
allyson alma alphonse alton alvaro alvin alyson alyssa amadou amalia amanda amara ambrose amelia
amelie amina aminata amir amira amit amos amy ana anastasia anatoly anders andre andrea andreas
andreea andrei andres andrew andrzej andy aneta angela angeles angelica angelika angelina angelique
angelo angie angus anika anil anita anja anjali anke ann anna annabel annabelle annalisa anne
annemarie annette annie annika ansel anselm anthea anthony antoine anton antonella antonia antonina
antonio anya aoife apinya archana archibald archie ariadne ariana arianna ariel arielle arif arjun
arkady arlene arlette arlo arman armand armando arnaud arne arno arnold arseny artem arthur artur
arturo arun arvid arvind aryan asad asha asher ashish ashlee ashleigh ashley ashok ashton asif asma
astrid athanasios athena aubree aubrey audrey aurelie aurelio aurora austin ava avery aya ayaan
ayanna ayesha aylin ayman ayo ayse azadeh aziz azra babajide babak baptiste barbara barbora barnaby
barney barry bart bartosz bashir beata beatrice beatrix beatriz beau becky belinda bella ben
benedict benedikt benita benjamin bennett bennie benny benoit bernadette bernard bernardino
bernardo bernd bernice bert berta bertha beth bethany betsy bettie bettina betty bev beverley
beverly bhavna bianca bilal birgit birgitta bjarne bjorn blaine blair blaise blake blanca bob
bogdan bonnie boris boyd bozena brad bradford bradley brady bram branden brandi brandon branislav
breanna breda brenda brendan brendon brent brett brian briana brianna brianne brice bridget brigid
brigitta brigitte britney brittany brittney brody bronwyn brooke bruce bruna bruno bryan bryant
bryce bryn bryson burak byron caitlin caitlyn caleb callum calum calvin cameron camila camille
candace candice carey carina carl carla carley carlo carlos carlton carly carmel carmela carmen
carol carole carolina caroline carolyn carolyne carrie carsten carter cary casey casimir caspar
casper cassandra cassidy cassie catalina caterina cathal catharina catherine cathleen cathy
catriona cecil cecilia cedric celeste celia celina celine cem cesar cesare chaim chandler chandra
chantal charlene charles charlie charlotte charlton charmaine chelsea chelsey chen cheryl chester
chiara chidi chidinma chika chinedu chloe chris chrissy christa christal christel christelle
christi christian christiane christie christina christine christoph christophe christopher christos
christy chukwu ciara ciaran cillian cindy claire clara clarence clarissa clark claudette claudia
claudine claudio claus clayton clemens clement clifford clint clinton clive clyde cody colby coleen
coletta colette colin colleen collin concetta connie connor conor conrad constance constantin
consuelo cora cordelia corey corina corinna corinne cornelia cornelius cory courtney craig cristian
cristiano cristina cristobal curtis cyndi cynthia cyril cyrus czeslaw dafydd dagmar dagny daisuke
dalia dalton damian damien damon dan dana danica daniel daniela daniele danielle danijel danijela
danilo danny danuta daphne darcy daria darin dario darius darko darlene darragh darrel darrell
darren darrin darryl daryl dave david davide davina davis davor dawson deandre deann deanna debbie
deborah debra declan deena deepa deepak deepika deirdre dejan delbert delia delilah delores
delphine demetrius demi dena denis denise deniz dennis denzel deon derek derick derrick desiree
desmond devin devon dexter diana diane diann dianna dianne diederik diego dieter dilip dimitri
dimitris dina dinesh dino dirk divya dmitri dmitry dogan dolores dominic dominica dominick dominik
dominika dominique donal donald donatella donna donnie donovan dora doreen dorian doris dorota
dorothea dorothy doug douglas doyle duane duc duncan dusan dustin dwayne dwight dylan eamon ebba
ebony ed edda eddie edgar edison edith edmund edna eduard eduardo edvard edward edwin edwina effie
efua egon eileen eilidh einar eira ekaterina ekkehard elaina elaine eldon eleanor elena eleni eli
eliana elias elif elijah elina elisa elisabeth elise elisha eliza elizabeth elke ella ellen ellie
elliot elliott ellis elmer elmo eloise elsa elsie elton elva elvira elvis elwood elzbieta emanuel
emeka emery emil emilia emilie emilio emily emine emma emmanuel emmanuelle emmett emory emre enid
enoch enrico enrique enzo eoin ephraim erasmus eric erica erich erick erik erika erin erla ernest
ernestine ernesto ernie errol ervin erwin eryk esme esmeralda esperanza esra esteban estella
estelle ester esther ethan ethel etienne etta eugen eugene eugenia eugenio eunice eva evan
evangeline evelyn everett evgeny evie ewa ewan ezra fabian fabien fabio fabrice faisal faiza farah
farhan farid farida farouk fatema fatih fatima fatimah fatma fatou fatoumata faye federica federico
felicia felicitas felicity felipe felix feng ferdinand ferenc fergus ferhat fernanda fernando fidel
filip filippo finlay finley finn fiona fionn firas florian florin floyd folake forrest frances
francesc francesca francesco francine francis francisco franciszek franck franco francois francoise
frankie franklin franz fred freda freddie frederic frederick frederik fredrick fredrik freya frida
friedrich fritz fumiko gabby gabriel gabriela gabriele gabriella gabrielle gael galina gareth
garrett garry garth gary gaston gavin gavriel gayle geert gemma genaro gene genevieve gennady geoff
geoffrey george georges georgette georgi georgiana georgina georgios gerald geraldine geraldo
gerard gerardo gerd gerda gerhard germaine gerry gert gertrud gertrude ghassan gheorghe giacomo
giancarlo gianluca gideon gilbert gilberto gilles gina ginny gino giorgia giorgio giovanna giovanni
gisela gisele giselle giulia giuliana giuseppe gladys gleb glen glenda glenn gloria glynn godfrey
gonzalo goran gordon gottfried graeme graham grainne grayson graziella greer greg gregor gregory
greta gretchen gretel griselda grzegorz guadalupe gudrun guido guillaume guillermina guillermo
gulshan gunnar gunther gus gustaf gustav gustavo gwen gwendolyn gwyneth gyorgy gyula habib hadiza
hakan hal haley halina hamid hamish hamza hana hanif hank hanna hannah hanne hannelore hannes hans
harald haresh hari harlan harley harold harpreet harriet harris harrison harry hartmut haruka
haruki harvey hasan hassan hattie haydar hayden haydn hayley hazel heath heather hector hedwig
heidi heike heiko heinrich heinz helen helena helene helga hellen helmut heloise hendrick hendrik
henning henri henrietta henrik henrique henry henryk herbert heriberto herman hermann hermine
hernan hettie hideo hilary hilda hildegard hiram hiroko hiromi hiroshi hisham holger hollis homer
horace horacio horst hortense howard howie hristo hubert huda hugh hugo humphrey hussain hussam
hussein huy hyun iain ian ibrahim ibrahima ida idris ifeoma ignacio ignacy ignatius igor ikram ilan
ilaria ileana ilka ilona ilse ilya iman imani imelda immanuel imogen imran ina ines inga inge
ingeborg ingo ingrid inigo inna ioana ioannis iolanda irena irene irina iris irma irvin irving
irwin isaac isabel isabela isabella isabelle isadora isaiah isha ishaan isidro isla ismail isolde
istvan itzel ivan ivana ivar ivette ivo ivy iwona iyad izabela jacek jacinta jacinto jackelyn
jackie jackson jaclyn jacob jacopo jacqueline jacquelyn jacques jada jade jaden jaime jaimie jake
jakob jakub jalen jamal jameel james jamie jamila jan jana jane janelle janet janette janice janie
janina janine janis janna jannik janusz jared jarek jaroslav jarrett jarrod jarvis jasmin jasmine
jasna jason jasper jaswinder javad javier jay jayden jaylen jayne jean jeanette jeanne jeannette
jeannie jeannine jed jeff jefferson jeffery jeffrey jeffry jelena jemima jen jenifer jenna jenni
jennie jennifer jenny jens jeremiah jeremias jeremy jermaine jerome jerri jerry jesper jess jesse
jessica jessie jessika jesus jeyaraj jill jillian jim jimena jimmy jin jitendra joachim joan joana
joanie joann joanna joanne joao joaquim joaquin jocelyn jochen jodi jodie jody joe joel joelle joey
johan johann johanna johannes john johnathan johnathon johnnie johnny johnson jolanta jolene jon
jonah jonas jonathan jonathon joni joost jordi jordyn jorg jorge jorgen joris jose josef josefa
josefina joseph josephina josephine josh joshua josiah josie josue jovan jovana joyce jozef juan
juana juancarlos juanita judah judd jude judi judie judith judy juergen jules julia julian juliana
julianna julianne julie julien juliet julieta juliette julio julius jun junko jurgen justin justina
justine justus justyna jutta jyoti kai kaitlin kaitlyn kalyani kamal kamala kamil kamila kamran
kaori kareem karen kari karim karin karina karl karla karolin karolina karsten karthik karyn kasey
kasia kasimir kassandra katarina katarzyna kate katelyn katerina katharina katharine kathe
katherine kathi kathie kathleen kathrin kathryn kathy katia katie katja katrin katrina katy katya
kaveh kavita kay kaye kayla kaylee kaylin kazimierz kazuko kazuo keegan keely keiko keira keisha
keith kelechi kelley kelli kellie kelly kelsey kelton kelvin kemal ken kendall kendra kendrick
kenji kenneth kenny kerem kermit kerri kerry kerstin kevin khadija khaled khalid khalil khan kiara
kiera kieran kieron kim kimberlee kimberley kimberly kip kiran kirill kirk kirsten kirstie kirstin
kirsty kjell klara klaudia klaus knut koffi kofi kojo konrad konstantin konstantinos kosta kris
krishna krista kristen kristi kristian kristie kristin kristina kristine kristopher kristy krystal
krystyna krzysztof kunal kurt kurtis kwabena kwame kweku kyle kylie kyra lachlan laila lakisha
lakshmi lamar lamont lana lanny lara larissa larry lars laszlo latasha latisha latonya latoya laura
lauren laurence laurene laurent laurie laverne lavinia lawrence lawson layla lea leah leander
leandra leandro leann leanna leanne lee leif leigh leila leland lemuel lena lennart lenny lenora
lenore leo leon leona leonard leonardo leonie leonor leopold leopoldo leroy lesley leslie lester
leszek leta leticia letitia levi lewis lexi lia liam liane libby lidia lidiya liesel lila lilian
liliana lilith lilla lilli lillian lily lina linda lindsay lindsey lindy ling linnea linus linwood
lionel lisa lisbeth lisette liudmila livia livio liz liza lizzie ljiljana lloyd logan lois lola
lonnie loraine loren lorena lorene lorenzo loretta lori lorie lorine lorna lorraine lothar lottie
louella louie louis louisa louise lowell lubomir luc luca lucas lucia lucian luciana luciano lucie
lucien lucile lucille lucinda lucius lucjan lucretia lucy ludmila ludwig luella luigi luis luisa
luiz luka lukas lukasz luke lukman lupe luther luukas luz luzia lydia lyle lyn lynda lynette lynn
lynne lynnette lyubov lyudmila maarten mabel mable maciej mackenzie macy maddie maddison madeleine
madeline madison madonna mads mae maeve magali magda magdalena magdalene maggie magnus maha mahdi
maher mahesh mahmoud mahmud maia maik maira maisie maja makoto malachi malcolm malgorzata malia
malik malika mallory mamadou mamie mandy manfred manfredo manish manoj manuel manuela mara marc
marcel marcela marcella marcellina marcello marcellus marcelo marci marcia marcie marcin marco
marcos marcus marcy marek margaret margarete margarida margarita margaux margery margie margit
margo margot margret marguerite maria mariah mariam mariana marianna marianne mariano marie mariela
mariella marietta marija marika marilena marilyn marin marina marinela mario mariola marion marisa
marisol marissa marita marius marjorie marko markus marlena marlene marlies marlo marlon marlys
marna marnie marshall marta marten martha marti martin martina martine marty marvin marwan mary
maryam maryann maryanne marybeth marylou masako masashi mateo mateusz mathias mathieu mathilde
matias matilda matilde matt matteo matthew matthias matthieu matthijs mattie maud maude maura
maureen maurice mauricio maurizio mauro mavis maxence maxim maxime maximilian maxine maxwell maya
maynard mayumi mbali mckenzie meagan meena meera megan meghan megumi mehdi mehmet mehmood mei
melania melanie melina melinda melisa melissa mellissa melvin mercedes meredith merle merlin
merrill merve mervin meryl mia micaela micah micha michael michaela michal michel michela michele
micheline michelle mickey miguel mihai mikael mikaela mikayla mike mikel mikhail mikko miklos
milagros milan mildred milena millicent milo milos miloslav milton mina mindy minerva minh minnie
mira miranda mirela miriam mirjam miro miroslav miroslava mirza misha mitch mitchell mitzi miyuki
moana mohamed mohammad mohammed mohan mohit moira moises mollie molly mona monica monika monique
mordechai morgan moritz morris morten moses moussa moustafa muhammad muhammed mukesh murat muriel
murray mustafa mustapha myles myra myriam myrna myron myrtle nabil nadeem nadezhda nadia nadine
nadja naila najib naledi nana nancy nandini nanette nannette naoko naomi narendra naseem nash nasir
nasser natalia natalie natalija natalya natasha nathalia nathalie nathan nathanael nathaniel navid
nayla neal ned neeraj neha neil nelson nestor nettie nevena neville ngozi nguyen nia niall niamh
nicholas nicholaus nick nicklas nicklaus nico nicola nicolae nicolas nicole nicoletta nicolette
niels nigel nihal nikhil nikhita nikita nikki niklas niko nikola nikolai nikolaos nikolas nikolay
nikos nils nilufer nina nisha nita nitin njeri nkechi noah nobuko noel noelia noelle noemi nolan
nona noor nora norah norbert norberto noreen norma norman norris nour noura nuala nuno nuria nurit
obinna octavia octavio odell odessa odette ofelia oksana ola olaf olawale ole oleg oleksandr
oleksii olena olga olin oliver olivia olivier ollie oluwaseun omar omari onur ophelia oren orhan
oriol orla orlaith orlando orson orville oscar oskar osman oswald oswaldo otis ottilie otto oumar
ousmane ove owen ozlem pablo padma padraig pallavi palmer paloma pamala pamela panagiotis paola
paolo parisa parveen pascal pascale pascoe pascual pasquale patrice patricia patrick patrik
patrizia patrycja patsy patti patty paul paula paulette pauli paulina pauline paulo pavel pavla
pavlo pawel peder pedro peggy pekka penelope penney pepe percy perla pernille perry persephone
petar pete peter petr petra petronella petros petrus petya phil philip philippa philippe phillip
philomena phoebe phyllis pia piero pierre pierrette piet pieter pietro pilar piotr placido pooja
pradeep prakash pramod prasad prashant praveen pravin preeti presley preston priscilla priya
priyanka przemyslaw puneet qasim quentin quincy quinn quintin quinton rachael rachel rachelle radek
radoslaw radu rafael rafaela rafal raffaele raffaella rafiq ragnar rahul raimund rainer raisa raj
raja rajeev rajesh rajiv rakesh raleigh ralf ralph ramesh rami ramiro ramon ramona randal randall
randi randolph randy rania ranjit raphael raphaelle raquel rashad rasheed rashid rashida rasmus
raul ravi raymond raymonde raymundo reba rebeca rebecca rebekah reece reem regan reggie regina
reginald reid reiko reina reiner reinhard reinhold rekha rekiya remi rena renaldo renata renate
renaud rene renee renzo reuben rex reyna reynaldo reza rhea rhian rhiannon rhoda rhonda rhys
ricardo riccardo richard richie rick ricky rigoberto rikard riley rina rita ritchie robert roberta
roberto robin rochelle rodney rodolfo rodrigo roger rohan rohini rohit roland rolando rolf romain
roman romeo ron ronald ronan ronda ronnie ronny roosevelt rory rosa rosalba rosalia rosalie
rosalind rosalinda rosalyn rosamund rosanna rosanne rosario roscoe roselyn rosemarie rosemary
rosetta rosie rosita roslyn ross rowan rowena roxana roxane roxanne roy royce rozanne ruben rudi
rudolf rudolph rudy rufus rupert ruslan russel russell ruta ruth ruthie ryan ryder ryszard sabina
sabine sabrina sachin sadia sadie saeed saeid saif sajid sakura salah saleem salim sally salma
salman salome salomon salvador salvatore sam samantha sami samir samira sammy samuel sana sandeep
sander sandra sandrine sandy sanford sanjana sanjay sanjeev santiago santino santosh sara sarah
sascha sasha saskia satoshi saul saundra scot scott scottie sean sebastian sebastien selena selim
selina selma serafina serena serge sergei sergey sergio seth seymour shahid shaikh shana shane
shania shanice shannon shanti shari sharlene sharon sharron shaun shauna shawn shawna shayla shayne
shea sheila shelby sheldon shelia shelley sheri sherman sherri sherrie sherry sherwin sheryl shinji
shirin shirley shiv shlomo shmuel shreya shruti sibusiso siddharth sidney siegfried sigmund sigrid
sigurd silas silke silvana silvia silvio simeon simon simona simone simran sinead siobhan sipho
skye skyler slawomir slobodan snezana socorro sofia sofie soledad solomon sondra sonia sonja sonny
sonya sophia sophie soraya soren sorin spencer spiros srdjan srinivas stacey stacie stacy stan
stanislav stanislaw stanley stavros stefan stefani stefania stefanie stefano steffen steffi stelios
stella stephan stephane stephanie stephanos stephen steve steven stevie stewart stig stuart sudhir
suhail sujata suman sumit sumitra sunil sunita surendra suresh susan susana susann susanna susanne
susie suzan suzanne suzette suzy svein sven sverre svetlana swati sybil sybille syed sylvain sylvia
sylvie sylwia szymon tabitha tadeusz taha takashi takeshi tamara tamera tami tamika tammie tammy
tamsin tania tanja tanvi tanya tara tarek tareq tariq tarun tasha tasneem tatiana tatjana tatyana
taylor ted teodor terence teresa teri terrance terrell terrence terri terry tess tessa thabo thad
thaddeus thandi thandiwe thanh thea thelma theo theodor theodora theodore theodoros theresa therese
theron thiago thibault thierry thom thomas thorsten thurman tia tiago tiana tibor tiffani tiffany
tillie tim timmy timo timothy timur tina titus tobias tobin toby todd tom tomas tomasz tomislav
tommie tommy tomoe tomoko toni tonia tony tonya torbjorn tori torsten tove tracey traci tracy
travis trent trenton treva trevor tricia trina trisha tristan troy trudi trudie trudy trygve tuan
tunde twila tyler tyra tyree tyrell tyrone tyson uchenna uday udo ulla ulrich ulrike ulysses uma
umar umberto unai uriel ursula usha usman uwe uzma vaclav vadim valdemar valentin valentina
valentino valeria valerie valeriy valery vance vanessa vasil vasile vasiliki vasily vaughn veda
velda velma venkat venkatesh vera verena vern verna verne vernon veronica veronika veronique vesna
vic vicente vicki vicky victor victoria victorine vida viera viggo vijay vikas vikki vikram viktor
viktoria vilma vinay vince vincent vincenzo vineet vinod viola violet violeta viorel virgil
virgilio vishal vitaly vito vittorio vivek vivian viviana vivienne vlad vladimir vladimira
vladislav vojtech volker volodymyr vusi waheed waldemar waldo waleed walid wallace wallis wally
walt walter wanda wang wanjiku warner warren warwick wayne wei weldon wendell wendy werner weronika
wesley whitney wieslaw wilbert wilbur wilburn wilda wilfred wilfredo wilfrid wilfried wilhelm
wilhelmina willa willard willem william willie willis wilma wilmer wilson wim winfred winifred
winnie winona winslow winston winthrop wioletta wladyslaw wojciech wolfgang woodrow wyatt xander
xavier xenia ximena xin xiomara yaa yaakov yahya yair yan yana yannick yara yaroslav yasemin yash
yasin yasmin yasmina yasmine yasser yaw yelena yesenia yetunde yiannis yigit ying yitzhak yoana
yoko yolanda yolande yosef yoshiko yousef youssef yousuf ysabel yuki yuko yulia yuliya yunus yuri
yurii yusuf yuval yves yvette yvon yvonne zach zachariah zachary zachery zack zahid zahra zaid
zainab zaki zane zara zbigniew zdenek zeinab zelda zeljko zelma zena zenon zeynab zeynep ziad
zinaida zita zlatko zoe zofia zoltan zora zoran zoya zsofia zsuzsanna zubair zuzana zuzanna
""".split())

# ── Patterns, as in the dataset ──────────────────────────────────────────────
_DAYS = (r"mon(?:day)?|tues?(?:day)?|wed(?:nesday)?|thur?s?(?:day)?|fri(?:day)?|sat(?:urday)?|"
         r"sun(?:day)?|today|tonight|tomorrow|tmr|yesterday|january|february|march|april|june|"
         r"july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept?|"
         r"oct|nov|dec")
_MASKS = [re.compile(pattern, flags) for pattern, flags in (
    (r"<\s*(?:https?://|www\.)[^<>]*>|<[^<>\s]+@[^<>\s]+>", re.I),     # <link>, <address>
    (r"<(?:[A-Z_#]+|fone no)>", 0),                                     # <URL>, <#>
    (r"\[(?:[A-Za-z]*url[^\]]*|redacted|[A-Z][A-Z_]+(?::[^\]]*)?|hxxps?:[^\]]*)\]", re.I),
    (r"(?:h(?:tt|xx)ps?\b|\bwww\b)\S*", re.I),                        # also broken links
    (r"\S+@\S+\.\w+", 0),
    (r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|co|uk|in|ly|me|cc|gd|us|io|xyz|top|online|site|"
     r"link|club|app|biz|tv|mobi|"
     # Not here: endings that are also words, such as "it", "be", "at", "no", "ie" and "hr"
     r"edu|gov|eu|pl|de|fr|ca|nl|es|ch|se|cz|au|nz|za|br|ar|cl|mx|jp|cn|kr|hk|tw|sg|vn|ru|ua|"
     r"tr|gr|ro|hu|bg|sk|dk|fi|lt|lv|ee|ng|ke|gh|il|ae|pk)\b(?:/\S*)?", re.I),
    (r"[£$€₹]\s?\S*\d\S*", 0),
    (r"\S*\d\S*", 0),                                                   # numbers and codes
    (rf"\b(?:{_DAYS})\b", re.I),
)]
# Placeholders: <<link>>, [Your Name], {FirstName}
_PLACEHOLDER = re.compile(r"<<[^<>]{1,30}>>|\[[^\[\]\n]{2,40}\]|\{\{?[A-Za-z_ ]{3,30}\}?\}"
                          r"|\bredacted(?:@redacted\.com)?\b|\bphishing@pot\b", re.I)
_GREETING = re.compile(r"\b((?:dear|hi|hello|hey|mr|mrs|ms|dr|sir|regards|sincerely|thanks|"
                       r"cheers|best)[.,!]?\s+(?:mr|mrs|ms|dr)?\.?\s*)((?:[A-Z][\w'-]+\s*){1,3})",
                       re.I)
_NOT_A_NAME = set("customer client user member valued account sir madam all team everyone friend "
                  "colleague colleagues employee student staff subscriber beneficiary partner "
                  "for you your the and to in regards wishes again we i this our please".split())
# Links inside other signs: _www.example.com_, xhttp://..., example.com/page
_WEB_ADDRESS = re.compile(r"\S*(?:https?:|hxxps?|www\.|\w\.[a-z]{2,}/)\S*", re.I)
_SURNAME = re.compile(rf"({MASK}\s+)[A-Z][a-z]+(?:-[A-Z][a-z]+)?\b(?=[\s,.;:!?)]|$)")

# Only tags that emails use, so that "a < b" or "<name>" is not taken for HTML
_HTML = re.compile(r"</?(?:html|head|body|style|div|span|table|tr|td|p|br|a|b|i|u|strong|em|font|"
                   r"img|ul|ol|li|h[1-6]|center|meta)(?:\s[^<>]*)?/?>", re.I)
_STYLE = re.compile(r"<style.*?(?:</style>|$)", re.S | re.I)


# The patterns below take cubic time on one long run of signs: 5,000 "@" took 46 s
_LONG_WORD = re.compile(rf"\S{{{LONGEST_WORD + 1},}}")


def _mask(text: str) -> str:
    text = unicodedata.normalize("NFKC", html.unescape(html.unescape(text)))
    text = _LONG_WORD.sub(f" {MASK} ", text)
    for pattern in _MASKS:
        text = pattern.sub(f" {MASK} ", text)
    text = re.sub(r"\b[A-Z][a-z]+\b",
                  lambda word: MASK if word[0].lower() in FIRST_NAMES else word[0], text)
    return _join_masks(clean_text(text, lowercase=False)).strip()


def _join_masks(text: str) -> str:
    return re.sub(rf"{MASK}(?:[\s.,:;/()-]*{MASK})+", MASK, text)


def _greeted(found: re.Match) -> str:
    words = found[2].split()
    if not words[0][0].isupper() or words[0].strip(",.").lower() in _NOT_A_NAME:
        return found[0]
    kept = next((i for i, word in enumerate(words)
                 if not word[0].isupper() or word.lower() in _NOT_A_NAME), len(words))
    return f"{found[1]} {MASK} {' '.join(words[kept:])} "


def mask_email(text: str) -> str:
    """The text with every link, address, number, date and known name as MASK."""
    text = _PLACEHOLDER.sub(f" {MASK} ", text[:READ_CHARS])
    text = _GREETING.sub(_greeted, text)
    text = _SURNAME.sub(r"\1", _mask(text))
    text = _LONG_WORD.sub(MASK, text)       # cleaning can join two words
    text = _WEB_ADDRESS.sub(MASK, re.sub(r"\S*@\S*", MASK, text))
    return " ".join(_join_masks(text).split())[:KEEP_CHARS]


def remove_masks(masked: str) -> str:
    return " ".join(masked.replace(MASK, " ").split())


def html_to_text(text: str) -> str:
    """The dataset takes HTML out before it masks, so pasted HTML needs the same."""
    if not _HTML.search(text):
        return text
    return clean_text(_STYLE.sub(" ", text), lowercase=False)


def masked_and_removed(text: str) -> str:
    """The text as a model trained on masked email reads it.  It can be empty."""
    return remove_masks(mask_email(html_to_text(text)))


def masking_checksum() -> str:
    """SHA-256 of this file: rules and name list together."""
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
