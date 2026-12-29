/**
 * Offline Disposable & Burner Email Blocker (zero external API keys).
 * Explicitly allows legitimate privacy-relay services (Apple Hide My Email,
 * Proton Pass, Fastmail, SimpleLogin, DuckDuckGo) so paying privacy-conscious
 * users are never false-positived.
 */

const PRIVACY_RELAY_DOMAINS = new Set([
  'privaterelay.appleid.com',
  'icloud.com',
  'passmail.net',
  'passinbox.com',
  'passfwd.com',
  'simplelogin.com',
  'simplelogin.co',
  'aleeas.com',
  'slmail.me',
  'duck.com',
  'mozmail.com',
  'fastmail.com',
  'proton.me',
  'protonmail.com'
]);

const DISPOSABLE_DOMAINS = new Set([
  '10minutemail.com', '10minutemail.net', '10minutemail.org', '10minemail.com',
  '20minutemail.com', '20minutemail.it', '33mail.com', 'anonbox.net',
  'binkmail.com', 'bobmail.info', 'bofthew.com', 'bugmenot.com',
  'bumpymail.com', 'burnermail.io', 'byom.de', 'cachedot.net',
  'crazymailing.com', 'deadaddress.com', 'despam.it', 'discard.email',
  'discardmail.com', 'discardmail.de', 'disposable.com', 'disposableaddress.com',
  'disposableemailaddresses.com', 'disposableinbox.com', 'disposeamail.com',
  'dispostable.com', 'dodgeit.com', 'dodgit.com', 'donemail.ru',
  'dontreg.com', 'dontsendmespam.de', 'drdrb.com', 'dropmail.me',
  'dump-email.info', 'dumpmail.de', 'e4ward.com', 'email60.com',
  'emaildienst.de', 'emailigo.de', 'emailinfive.com', 'emailmiser.com',
  'emailondeck.com', 'emailsensei.com', 'emailtemporario.com.br', 'emailwarden.com',
  'fakeinbox.com', 'fakeinformation.com', 'fakemail.fr', 'fakemailgenerator.com',
  'filzmail.com', 'fizmail.com', 'frapmail.com', 'front14.org',
  'get1mail.com', 'get2mail.fr', 'getairmail.com', 'getnada.com',
  'getonemail.com', 'ghosttexter.de', 'girlsundertheinfluence.com', 'gishpuppy.com',
  'grr.la', 'guerrillamail.biz', 'guerrillamail.com', 'guerrillamail.de',
  'guerrillamail.info', 'guerrillamail.net', 'guerrillamail.org', 'guerrillamailblock.com',
  'harakirimail.com', 'hatespam.org', 'hidemail.de', 'hmamail.com',
  'hopemail.biz', 'ieatspam.eu', 'ieatspam.info', 'imails.info',
  'inboxalias.com', 'inboxbear.com', 'inboxclean.com', 'inboxclean.org',
  'incognitomail.com', 'incognitomail.net', 'incognitomail.org', 'insorg-mail.info',
  'instant-mail.de', 'ipoo.org', 'irish2me.com', 'jetable.com',
  'jetable.fr.nf', 'jetable.net', 'jetable.org', 'jnxjn.com',
  'junk1e.com', 'kasmail.com', 'keepmymail.com', 'killmail.com',
  'killmail.net', 'klassmaster.com', 'klzlk.com', 'kulturbetrieb.info',
  'kurzepost.de', 'lawlita.com', 'letthemeatspam.com', 'lhsdv.com',
  'lifebyfood.com', 'link2mail.net', 'litedrop.com', 'lol.ovpn.to',
  'lookugly.com', 'lopl.co.cc', 'lortemail.dk', 'lr78.com',
  'm4ilweb.info', 'maboard.com', 'mail-temporaire.fr', 'mail.by',
  'mail.mezimages.net', 'mail2rss.org', 'mail333.com', 'mail4trash.com',
  'mailbidon.com', 'mailblocks.com', 'mailcatch.com', 'maildrop.cc',
  'maileater.com', 'mailexpire.com', 'mailfa.tk', 'mailforspam.com',
  'mailfreeonline.com', 'mailguard.me', 'mailin8r.com', 'mailinater.com',
  'mailinator.com', 'mailinator.net', 'mailinator.org', 'mailinator2.com',
  'mailincubator.com', 'mailismagic.com', 'mailme.ir', 'mailme.lv',
  'mailmetrash.com', 'mailmoat.com', 'mailnesia.com', 'mailnull.com',
  'mailorg.org', 'mailpick.biz', 'mailrock.biz', 'mailscrap.com',
  'mailshell.com', 'mailsiphon.com', 'mailslite.com', 'mailtemp.info',
  'mailtothis.com', 'mailtrash.net', 'mailtv.net', 'mailtv.tv',
  'mailzilla.com', 'mailzilla.org', 'makemetheking.com', 'mbx.cc',
  'mega.zik.dj', 'meinspamschutz.de', 'meltmail.com', 'messagebeamer.de',
  'mierdamail.com', 'mintemail.com', 'mjukglass.nu', 'moakt.com',
  'mobi.web.id', 'mobileninja.co.uk', 'mohmal.com', 'moncourrier.fr.nf',
  'monemail.fr.nf', 'monmail.fr.nf', 'mt2009.com', 'mt2014.com',
  'mycleaninbox.net', 'mymail-in.net', 'mypacks.net', 'mypartyclip.de',
  'myphantomemail.com', 'mysamp.de', 'mytempemail.com', 'mytrashmail.com',
  'nada.email', 'neomailbox.com', 'nepwk.com', 'nervmich.net',
  'nervtmich.net', 'netmails.com', 'netmails.net', 'netzidiot.de',
  'neverbox.com', 'no-spam.ws', 'nobulk.com', 'noclickemail.com',
  'nogmailspam.info', 'nomail.xl.cx', 'nomail2me.com', 'nomorespamemails.com',
  'nospam.ze.tc', 'nospam4.us', 'nospamfor.us', 'nospamthanks.info',
  'notmailinator.com', 'nowmymail.com', 'nurfuerspam.de', 'nus.edu.sg',
  'nwldx.com', 'objectmail.com', 'obobbo.com', 'oneoffemail.com',
  'onewaymail.com', 'online.ms', 'oopi.org', 'ordinaryamerican.net',
  'otherinbox.com', 'ourklips.com', 'outlawspam.com', 'ovpn.to',
  'owlpic.com', 'pancakemail.com', 'pimpedupmyspace.com', 'pjjkp.com',
  'plexolan.de', 'poczta.onet.pl', 'politikerclub.de', 'poofy.org',
  'pookmail.com', 'privacy.net', 'proxymail.eu', 'prtnx.com',
  'putthisinyourspamdatabase.com', 'qq.com.invalid', 'quickinbox.com', 'rcpt.at',
  'recode.me', 'recursor.net', 'regbypass.com', 'regbypass.comsafe-mail.net',
  'rejectmail.com', 'rhyta.com', 'rklips.com', 'rmqkr.net',
  'rppkn.com', 'rtrtr.com', 's0ny.net', 'safe-mail.net',
  'safersignup.de', 'safetymail.info', 'safetypost.de', 'sandelf.de',
  'saynotospams.com', 'selfdestructingmail.com', 'sendspamhere.com', 'sharklasers.com',
  'shieldedmail.com', 'shiftmail.com', 'shitmail.me', 'shortmail.net',
  'sibmail.com', 'skeefmail.com', 'slaskpost.se', 'slopsbox.com',
  'smellfear.com', 'snakemail.com', 'sneakemail.com', 'snkmail.com',
  'sofimail.com', 'sofort-mail.de', 'sogetthis.com', 'soodonims.com',
  'spam.la', 'spam.su', 'spam4.me', 'spamavert.com',
  'spambob.com', 'spambob.net', 'spambob.org', 'spambog.com',
  'spambog.de', 'spambog.ru', 'spambox.info', 'spambox.irishspringrealty.com',
  'spambox.us', 'spamcannon.com', 'spamcannon.net', 'spamcero.com',
  'spamcon.org', 'spamcorptastic.com', 'spamcowboy.com', 'spamcowboy.net',
  'spamcowboy.org', 'spamday.com', 'spamex.com', 'spamfree24.com',
  'spamfree24.de', 'spamfree24.eu', 'spamfree24.info', 'spamfree24.net',
  'spamfree24.org', 'spamgourmet.com', 'spamgourmet.net', 'spamgourmet.org',
  'spamherelots.com', 'spamhereplease.com', 'spamhole.com', 'spamify.com',
  'spaminator.de', 'spamkill.info', 'spaml.com', 'spaml.de',
  'spammotel.com', 'spamobox.com', 'spamoff.de', 'spamslicer.com',
  'spamspot.com', 'spamthis.co.uk', 'spamthisplease.com', 'spamtrail.com',
  'speed.1s.fr', 'supergreatmail.com', 'supermailer.jp', 'suremail.info',
  'tagyourself.com', 'teewars.org', 'teleworm.com', 'teleworm.us',
  'temp-mail.io', 'temp-mail.org', 'temp-mail.ru', 'tempalias.com',
  'tempe-mail.com', 'tempemail.biz', 'tempemail.co.za', 'tempemail.com',
  'tempemail.net', 'tempinbox.co.uk', 'tempinbox.com', 'tempmail.co',
  'tempmail.de', 'tempmail.eu', 'tempmail.it', 'tempmail.net',
  'tempmail.plus', 'tempmail.us', 'tempmail2.com', 'tempmaildemo.com',
  'tempmailer.com', 'tempmailer.de', 'tempomail.fr', 'temporarily.de',
  'temporarioemail.com.br', 'temporaryemail.net', 'temporaryemail.us',
  'temporaryforwarding.com', 'temporaryinbox.com', 'temporarymailaddress.com',
  'tempr.email', 'tempsky.com', 'tempthe.net', 'thankyou2010.com',
  'thisisnotmyrealemail.com', 'throwawayemailaddress.com', 'throwawaymail.com',
  'tilien.com', 'tmailinator.com', 'tradermail.info', 'trash-amil.com',
  'trash-mail.at', 'trash-mail.com', 'trash-mail.de', 'trash2009.com',
  'trashdevil.com', 'trashdevil.de', 'trashemail.de', 'trashmail.at',
  'trashmail.com', 'trashmail.de', 'trashmail.me', 'trashmail.net',
  'trashmail.org', 'trashmail.ws', 'trashmailer.com', 'trashymail.com',
  'trashymail.net', 'trbvm.com', 'turual.com', 'twinmail.de',
  'tyldd.com', 'uggsrock.com', 'upliftnow.com', 'uplipht.com',
  'venompen.com', 'veryrealemail.com', 'viditag.com', 'viewcastmedia.com',
  'viewcastmedia.net', 'viewcastmedia.org', 'webm4il.info', 'wegwerfadresse.de',
  'wegwerfemail.com', 'wegwerfemail.de', 'wegwerfmail.de', 'wegwerfmail.net',
  'wegwerfmail.org', 'wetrainbayarea.com', 'wetrainbayarea.org', 'wh4f.org',
  'whyspam.me', 'willselfdestruct.com', 'winemaven.info', 'wronghead.com',
  'wuzup.net', 'wuzupmail.net', 'www.e4ward.com', 'www.gishpuppy.com',
  'www.mailinator.com', 'wwwnew.eu', 'xagloo.com', 'xemaps.com',
  'xents.com', 'xmaily.com', 'xoxy.net', 'yep.it',
  'yogamaven.com', 'yopmail.com', 'yopmail.fr', 'yopmail.net',
  'yuurok.com', 'zehnminutenmail.de', 'zippymail.info', 'zoaxe.com', 'zoemail.org'
]);

export function classifyEmailAddress(email, { extraBlockedDomains = [], extraAllowedDomains = [] } = {}) {
  const raw = String(email || '').trim().toLowerCase();
  const at = raw.lastIndexOf('@');
  if (at <= 0 || at === raw.length - 1) {
    return Object.freeze({ valid: false, disposable: false, privacyRelay: false, reason: 'INVALID_EMAIL_FORMAT' });
  }
  const local = raw.slice(0, at);
  const domain = raw.slice(at + 1);
  const allowed = new Set(extraAllowedDomains.map((d) => String(d).trim().toLowerCase()));
  if (allowed.has(domain) || PRIVACY_RELAY_DOMAINS.has(domain)) {
    return Object.freeze({ valid: true, disposable: false, privacyRelay: PRIVACY_RELAY_DOMAINS.has(domain), plusAlias: local.includes('+'), domain });
  }
  const blocked = new Set(extraBlockedDomains.map((d) => String(d).trim().toLowerCase()));
  const isDisposable = DISPOSABLE_DOMAINS.has(domain) || blocked.has(domain);
  const plusAlias = local.includes('+');
  const numericTrialAlias = /\+(?:test|trial|free|promo)?\d{1,6}$/.test(local);
  return Object.freeze({
    valid: true,
    disposable: isDisposable,
    privacyRelay: false,
    plusAlias,
    suspiciousTrialAlias: numericTrialAlias,
    domain,
    reason: isDisposable ? 'DISPOSABLE_EMAIL_DOMAIN' : null
  });
}

export const DISPOSABLE_DOMAIN_COUNT = DISPOSABLE_DOMAINS.size;
