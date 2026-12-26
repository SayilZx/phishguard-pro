"""
scripts/fresh_test_sites.py
===========================
Ordinary sites for the fresh test of URL model v2.1.

The list was fixed before any model scored a page of these sites.  In each group
the sites are taken in this order until the wanted number is reached.  A site is
skipped when its domain is in any earlier data, or when Common Crawl has no page.
"""

# group -> (wanted, candidates)
NIGERIAN = {
    "Nigerian bank or fintech": (14, [
        "stanbicibtcbank.com", "ecobank.com", "jaizbankplc.com", "lotusbank.com", "tajbank.com",
        "parallexbank.com", "titantrustbank.com", "premiumtrustbank.com", "globusbank.com",
        "optimusbank.com", "paystack.com", "flutterwave.com", "palmpay.com", "moniepoint.com",
        "piggyvest.com", "cowrywise.com", "remita.net", "interswitchgroup.com",
        "nibss-plc.com.ng", "ndic.gov.ng", "leadway.com", "axamansard.com", "aiicoplc.com",
        "ngxgroup.com"]),
    "Nigerian university": (18, [
        "lautech.edu.ng", "eksu.edu.ng", "aaua.edu.ng", "fuoye.edu.ng", "funaab.edu.ng",
        "uniabuja.edu.ng", "unical.edu.ng", "uniuyo.edu.ng", "unimaid.edu.ng", "udusok.edu.ng",
        "delsu.edu.ng", "babcock.edu.ng", "run.edu.ng", "lmu.edu.ng", "bellsuniversity.edu.ng",
        "pau.edu.ng", "nou.edu.ng", "kwasu.edu.ng", "rsu.edu.ng", "futo.edu.ng", "unizik.edu.ng",
        "esut.edu.ng", "aun.edu.ng", "yabatech.edu.ng", "federalpolyilaro.edu.ng",
        "tasued.edu.ng", "oouagoiwoye.edu.ng"]),
    "Nigerian government": (18, [
        "firs.gov.ng", "nafdac.gov.ng", "ncdc.gov.ng", "immigration.gov.ng", "customs.gov.ng",
        "inecnigeria.org", "waecnigeria.org", "nuc.edu.ng", "tetfund.gov.ng", "nysc.gov.ng",
        "frsc.gov.ng", "npf.gov.ng", "efcc.gov.ng", "sec.gov.ng", "cac.gov.ng",
        "budgetoffice.gov.ng", "nigerianstat.gov.ng", "health.gov.ng", "education.gov.ng",
        "lagosstate.gov.ng", "oyostate.gov.ng", "kdsg.gov.ng", "nerc.gov.ng", "pencom.gov.ng",
        "naicom.gov.ng", "nigerianports.gov.ng", "statehouse.gov.ng", "nimasa.gov.ng"]),
    "Nigerian news": (12, [
        "nairametrics.com", "thewhistler.ng", "pmnewsnigeria.com", "techcabal.com",
        "techpoint.africa", "bellanaija.com", "pulse.ng", "completesports.com", "gazettengr.com",
        "businesspost.ng", "theeagleonline.com.ng", "radionigeria.gov.ng", "nta.ng",
        "icirnigeria.org", "von.gov.ng", "newtelegraphng.com", "dailytimesng.com",
        "championnews.com.ng", "blueprint.ng", "hallmarknews.com", "economicconfidential.com"]),
    "Other Nigerian": (13, [
        "slot.ng", "mtn.ng", "gloworld.com", "9mobile.com.ng", "airtel.com.ng", "dangote.com",
        "jiji.ng", "jobberman.com", "propertypro.ng", "nigeriapropertycentre.com",
        "pointekonline.com", "ikejaelectric.com", "ekedp.com", "abujaelectricity.com",
        "flyairpeace.com", "arikair.com", "hotels.ng", "wakanow.com", "travelstart.com.ng",
        "myschool.ng", "reliancehmo.com", "nigerianbar.org.ng", "coren.gov.ng", "icanig.org"]),
}
OTHER = {
    "Other university": (12, [
        "cam.ac.uk", "stanford.edu", "harvard.edu", "uct.ac.za", "ug.edu.gh", "uonbi.ac.ke",
        "mak.ac.ug", "wits.ac.za", "nus.edu.sg", "unimelb.edu.au", "ubc.ca", "ethz.ch", "tum.de",
        "knust.edu.gh", "ucc.edu.gh", "ku.ac.ke", "udsm.ac.tz", "ukzn.ac.za", "iitb.ac.in",
        "uio.no", "helsinki.fi", "unam.mx", "usp.br"]),
    "Other government or international body": (10, [
        "canada.ca", "usa.gov", "cdc.gov", "nih.gov", "europa.eu", "worldbank.org", "imf.org",
        "unicef.org", "wto.org", "redcross.org", "ghana.gov.gh", "statssa.gov.za", "knbs.or.ke",
        "afdb.org", "ecowas.int", "au.int", "msf.org", "icrc.org", "treasury.go.ke", "kra.go.ke", "bog.gov.gh", "sars.gov.za",
        "parliament.gh", "bundestag.de", "stortinget.no", "government.nl"]),
    "Other news": (6, [
        "cbc.ca", "abc.net.au", "euronews.com", "rfi.fr", "thehindu.com", "japantimes.co.jp",
        "news24.com", "nation.africa", "citinewsroom.com", "monitor.co.ug", "myjoyonline.com",
        "graphic.com.gh", "dailymaverick.co.za", "irishtimes.com",
        "capitalfm.co.ke", "the-star.co.ke", "newvision.co.ug", "iol.co.za", "timeslive.co.za",
        "standardmedia.co.ke"]),
    "Other technology or reference": (10, [
        "apache.org", "kernel.org", "postgresql.org", "djangoproject.com", "php.net", "ubuntu.com",
        "gnu.org", "r-project.org", "nodejs.org", "britannica.com", "gutenberg.org", "nature.com",
        "plos.org", "si.edu", "freebsd.org", "sqlite.org", "gimp.org", "blender.org",
        "libreoffice.org", "videolan.org", "haskell.org", "lua.org", "openbsd.org", "netbsd.org",
        "gnome.org", "kde.org", "openssl.org", "curl.se", "vim.org"]),
}
