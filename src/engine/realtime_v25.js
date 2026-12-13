import { withTtlCache } from './ttl_cache.js';

const WEBIN_UA = 'WebinStudio support@webinstudio.co.kr';
const RDAP_UA = 'WebinStudio-RDAP/2.6 (+https://webinstudio-plugins.github.io/webin-studio-products/)';
const DEFAULT_TIMEOUT_MS = 7000;

class InputValidationError extends Error {
  constructor(message, code = 'INVALID_INPUT') {
    super(message);
    this.name = 'InputValidationError';
    this.statusCode = 400;
    this.code = code;
  }
}

async function withEdgeCache(cacheKey, ttlSeconds, computeFn) {
  return withTtlCache(`v25:${cacheKey}`, ttlSeconds, computeFn);
}

async function fetchJson(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  try {
    const res = await fetch(url, {
      ...options,
      signal: options.signal || AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    return { ok: res.ok, status: res.status, data, rawText: text, error: res.ok ? null : `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, status: 0, data: null, rawText: '', error: err?.message || String(err) };
  }
}

async function fetchText(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  try {
    const res = await fetch(url, {
      ...options,
      signal: options.signal || AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, text, error: res.ok ? null : `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, status: 0, text: '', error: err?.message || String(err) };
  }
}

async function queryCloudflareDoh(name, type = 'MX') {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  return fetchJson(url, { headers: { Accept: 'application/dns-json' } });
}

function roundNum(n, digits = 6) {
  if (!Number.isFinite(n)) return null;
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

// ============================================================================
// 1. /v1/token-risk-verdict ($0.005) — DexScreener + GoPlus Security API
// ============================================================================
const CHAIN_ID_MAP = {
  base: { id: '8453', dex: 'base' },
  ethereum: { id: '1', dex: 'ethereum' },
  eth: { id: '1', dex: 'ethereum' },
  bsc: { id: '56', dex: 'bsc' },
  bnb: { id: '56', dex: 'bsc' },
  arbitrum: { id: '42161', dex: 'arbitrum' },
  arb: { id: '42161', dex: 'arbitrum' },
  optimism: { id: '10', dex: 'optimism' },
  op: { id: '10', dex: 'optimism' },
  polygon: { id: '137', dex: 'polygon' },
  matic: { id: '137', dex: 'polygon' },
  solana: { id: 'solana', dex: 'solana' },
  sol: { id: 'solana', dex: 'solana' },
};

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const SOL_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export async function analyzeTokenRiskVerdict({ tokenAddress, token, query, chain = 'base' } = {}) {
  const started = Date.now();
  const rawInput = String(tokenAddress ?? token ?? query ?? '').trim();
  if (!rawInput || rawInput.length > 128) {
    throw new InputValidationError('A valid tokenAddress (0x EVM / Solana mint) or token symbol is required.', 'INVALID_TOKEN');
  }

  const normChainKey = String(chain || 'base').trim().toLowerCase();
  const chainMeta = CHAIN_ID_MAP[normChainKey] || CHAIN_ID_MAP.base;
  const isEvm = EVM_ADDR_RE.test(rawInput);
  const isSol = !isEvm && SOL_ADDR_RE.test(rawInput) && (normChainKey === 'solana' || normChainKey === 'sol' || rawInput.length >= 32);

  return withEdgeCache(`token-risk:${chainMeta.dex}:${rawInput.toLowerCase()}`, 45, async () => {
    const dexUrl =
      isEvm || isSol
        ? `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(rawInput)}`
        : `https://api.dexscreener.com/latest/dex/search?q=${encodeURIComponent(rawInput)}`;

    const fetchGoPlus = async (addr, targetChain) => {
      if (!addr) return { ok: false, data: null, error: 'no_address' };
      if (targetChain === 'solana') {
        return fetchJson(`https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses=${encodeURIComponent(addr)}`);
      }
      const cid = CHAIN_ID_MAP[targetChain]?.id || chainMeta.id;
      if (!cid || cid === 'solana') return { ok: false, data: null, error: 'unsupported_chain' };
      return fetchJson(`https://api.gopluslabs.io/api/v1/token_security/${cid}?contract_addresses=${encodeURIComponent(addr.toLowerCase())}`);
    };

    let dexRes;
    let gpRes;
    if (isEvm || isSol) {
      [dexRes, gpRes] = await Promise.all([
        fetchJson(dexUrl),
        fetchGoPlus(rawInput, isSol ? 'solana' : chainMeta.dex),
      ]);
    } else {
      dexRes = await fetchJson(dexUrl);
      const firstPairs = Array.isArray(dexRes.data?.pairs) ? dexRes.data.pairs : [];
      const sorted = [...firstPairs].sort((a, b) => Number(b?.liquidity?.usd || 0) - Number(a?.liquidity?.usd || 0));
      const matched = sorted.find((p) => String(p.chainId || '').toLowerCase() === chainMeta.dex) || sorted[0];
      gpRes = matched?.baseToken?.address
        ? await fetchGoPlus(matched.baseToken.address, String(matched.chainId || chainMeta.dex).toLowerCase())
        : { ok: false, data: null, error: 'token_not_resolved' };
    }

    const pairs = Array.isArray(dexRes.data?.pairs) ? dexRes.data.pairs : [];
    const sortedPairs = [...pairs].sort((a, b) => Number(b?.liquidity?.usd || 0) - Number(a?.liquidity?.usd || 0));
    const bestPair =
      sortedPairs.find((p) => String(p.chainId || '').toLowerCase() === chainMeta.dex) ||
      sortedPairs[0] ||
      null;

    const resolvedChain = String(bestPair?.chainId || (isSol ? 'solana' : chainMeta.dex)).toLowerCase();
    const resolvedChainId = CHAIN_ID_MAP[resolvedChain]?.id || chainMeta.id;
    const resolvedAddress = isEvm
      ? rawInput.toLowerCase()
      : isSol
        ? rawInput
        : String(bestPair?.baseToken?.address || rawInput).toLowerCase();

    const gpResultMap = gpRes?.ok && gpRes.data?.result && typeof gpRes.data.result === 'object' ? gpRes.data.result : null;
    const gpEntry = gpResultMap
      ? gpResultMap[resolvedAddress] || gpResultMap[resolvedAddress.toLowerCase()] || Object.values(gpResultMap)[0] || null
      : null;

    if (!bestPair && !gpEntry) {
      return {
        ok: true,
        generatedAt: new Date().toISOString(),
        latencyMs: Date.now() - started,
        chain: resolvedChain,
        chainId: resolvedChainId,
        tokenAddress: resolvedAddress,
        name: null,
        symbol: null,
        market: null,
        security: { goplusAvailable: false, flags: ['no_onchain_data_found'] },
        riskScore: 80,
        verdict: 'HIGH_RISK',
        warnings: ['No active DEX liquidity pairs or GoPlus security record found for this token/chain.'],
        sources: { dexscreener: dexRes.ok, goplus: gpRes.ok },
      };
    }

    const liquidityUsd = Number(bestPair?.liquidity?.usd || 0);
    const fdv = Number(bestPair?.fdv || 0) || null;
    const marketCap = Number(bestPair?.marketCap || 0) || null;
    const volume24hUsd = Number(bestPair?.volume?.h24 || 0);
    const priceUsd = bestPair?.priceUsd !== undefined ? Number(bestPair.priceUsd) : null;
    const priceChange24hPct = bestPair?.priceChange?.h24 !== undefined ? Number(bestPair.priceChange.h24) : null;

    const isHoneypot = gpEntry?.is_honeypot === '1';
    const isMintable = gpEntry?.is_mintable === '1' || gpEntry?.mintable?.status === '1';
    const isProxy = gpEntry?.is_proxy === '1';
    const isOpenSource = gpEntry ? gpEntry.is_open_source !== '0' : null;
    const cannotSellAll = gpEntry?.cannot_sell_all === '1';
    const ownerChangeBalance = gpEntry?.owner_change_balance === '1';
    const hiddenOwner = gpEntry?.hidden_owner === '1';
    const transferPausable = gpEntry?.transfer_pausable === '1';
    const buyTaxPct = gpEntry?.buy_tax !== undefined && gpEntry?.buy_tax !== '' ? roundNum(Number(gpEntry.buy_tax) * 100, 2) : null;
    const sellTaxPct = gpEntry?.sell_tax !== undefined && gpEntry?.sell_tax !== '' ? roundNum(Number(gpEntry.sell_tax) * 100, 2) : null;
    const holderCount = gpEntry?.holder_count !== undefined ? Number(gpEntry.holder_count) : null;
    const lpHolderCount = gpEntry?.lp_holder_count !== undefined ? Number(gpEntry.lp_holder_count) : null;

    let riskScore = 0;
    const flags = [];
    const warnings = [];

    if (isHoneypot) { riskScore += 75; flags.push('HONEYPOT'); warnings.push('GoPlus flagged this token as a HONEYPOT.'); }
    if (cannotSellAll) { riskScore += 40; flags.push('CANNOT_SELL_ALL'); warnings.push('Holders may be unable to sell 100% of balance.'); }
    if (ownerChangeBalance) { riskScore += 35; flags.push('OWNER_CAN_MODIFY_BALANCE'); warnings.push('Privileged owner can alter user balances.'); }
    if (sellTaxPct !== null && sellTaxPct > 10) { riskScore += 35; flags.push('HIGH_SELL_TAX'); warnings.push(`High sell tax detected (${sellTaxPct}%).`); }
    else if (sellTaxPct !== null && sellTaxPct > 5) { riskScore += 15; flags.push('MODERATE_SELL_TAX'); }
    if (buyTaxPct !== null && buyTaxPct > 10) { riskScore += 25; flags.push('HIGH_BUY_TAX'); warnings.push(`High buy tax detected (${buyTaxPct}%).`); }
    if (isOpenSource === false) { riskScore += 20; flags.push('UNVERIFIED_SOURCE'); warnings.push('Contract source code is not verified/open-source.'); }
    if (hiddenOwner) { riskScore += 15; flags.push('HIDDEN_OWNER'); }
    if (isMintable) { riskScore += 10; flags.push('MINTABLE'); }
    if (transferPausable) { riskScore += 10; flags.push('TRANSFER_PAUSABLE'); }
    if (isProxy) { riskScore += 5; flags.push('UPGRADEABLE_PROXY'); }

    if (!bestPair) {
      riskScore += 30;
      flags.push('NO_DEX_LIQUIDITY');
      warnings.push('No active DexScreener pool found.');
    } else if (liquidityUsd < 10000) {
      riskScore += 25;
      flags.push('VERY_LOW_LIQUIDITY');
      warnings.push(`Very low DEX liquidity ($${Math.round(liquidityUsd)}).`);
    } else if (liquidityUsd < 50000) {
      riskScore += 10;
      flags.push('LOW_LIQUIDITY');
    }

    if (!gpEntry) {
      warnings.push('GoPlus security record unavailable for this token; verdict relies primarily on DEX liquidity metrics.');
    }

    riskScore = Math.min(100, Math.max(0, riskScore));
    const verdict = isHoneypot || riskScore >= 60 ? 'HIGH_RISK' : riskScore >= 26 ? 'CAUTION' : 'SAFE';

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      chain: resolvedChain,
      chainId: resolvedChainId,
      tokenAddress: resolvedAddress,
      name: gpEntry?.token_name || bestPair?.baseToken?.name || null,
      symbol: gpEntry?.token_symbol || bestPair?.baseToken?.symbol || null,
      market: bestPair
        ? {
            priceUsd,
            liquidityUsd: roundNum(liquidityUsd, 2),
            fdv,
            marketCap,
            volume24hUsd: roundNum(volume24hUsd, 2),
            priceChange24hPct,
            dexId: bestPair.dexId || null,
            pairAddress: bestPair.pairAddress || null,
            pairUrl: bestPair.url || null,
            pairCount: pairs.length,
          }
        : null,
      security: {
        goplusAvailable: Boolean(gpEntry),
        isHoneypot,
        isMintable,
        isProxy,
        isOpenSource,
        buyTaxPct,
        sellTaxPct,
        cannotSellAll,
        ownerChangeBalance,
        hiddenOwner,
        transferPausable,
        holderCount,
        lpHolderCount,
        flags,
      },
      riskScore,
      verdict,
      warnings,
      sources: { dexscreener: dexRes.ok, goplus: Boolean(gpEntry) },
    };
  });
}

// ============================================================================
// 2. /v1/email-verify ($0.002) — RFC 5322 + 320+ Disposable List + CF DoH
// ============================================================================
const DISPOSABLE_DOMAINS_RAW = [
  '0-mail.com 0815.ru 0clickemail.com 0wnd.net 0wnd.org 10mail.org 10minut.com.pl 10minutemail.be 10minutemail.cf 10minutemail.co.uk 10minutemail.co.za 10minutemail.com 10minutemail.de 10minutemail.ga 10minutemail.gq 10minutemail.ml 10minutemail.net 10minutemail.nl 10minutemail.org 10minutemail.us',
  '123-m.com 12minutemail.com 1ce.us 1chuan.com 1mail.ml 1pad.de 1zhuan.com 20email.eu 20email.it 20mail.eu 20mail.in 20mail.it 20minutemail.com 20minutemail.it 21cn.com 24hourmail.com 2prong.com 30minutemail.com 33mail.com 3d-painting.com',
  '4warding.com 4warding.net 4warding.org 5mail.cf 5mail.ga 60minutemail.com 675hosting.com 6ip.us 6paq.com 6url.com 75hosting.com 7days-printing.com 7mail.ga 7mail.ml 7tags.com 8mail.cf 8mail.ga 8mail.ml 99experts.com 9ox.net',
  'a-bc.net afrobacon.com agedmail.com ajaxapp.net amilegit.com amiri.net amiriindustries.com anonbox.net anonmails.de anonymbox.com antichef.com antichef.net antispam.de armyspy.com azmeil.tk b2cmail.de binkmail.com bio-muesli.net bobmail.info bodhi.lawlita.com',
  'bofthew.com bouncr.com breakthru.com brefmail.com brennendesreich.de broadbandninja.com bspamfree.org bugmenot.com bumper.com bund.us burnermail.io burstmail.info buyusedlibrarybooks.org byom.de c2.hu cachedot.net casualdx.com centermail.com centermail.net chammy.info',
  'childsavetrust.org chogmail.com choicemail1.com clrmail.com cmail.net cmail.org coldemail.info cool.fr.nf correo.blogos.net cosmorph.com courriel.fr.nf courrieltemporaire.com cpok.org cubiclink.com curryworld.de cust.in cyd.me dacoolest.com dandikmail.com dayrep.com',
  'dcemail.com deadaddress.com deadspam.com dealja.com despam.it despammed.com devnullmail.com dfgh.net digitalsanctuary.com dingbone.com discard.cf discard.email discard.ga discard.gq discard.ml discard.tk discardmail.com discardmail.de disposable.cf disposable.ga',
  'disposable.ml disposableaddress.com disposableemailaddresses.com disposableinbox.com dispose.it disposeamail.com disposemail.com dispostable.com dm.w3internet.co.uk dodgeit.com dodgit.com dodgit.org donemail.ru dontreg.com dontsendmespam.de drdrb.com drdrb.net dropcake.de dropmail.me dtm.cc',
  'dump-email.info dumpandjunk.com dumpmail.de dumpyemail.com e-mail.com e-mail.org e4ward.com easytrashmail.com ee1.pl ee2.pl eelmail.com einrot.com email-fake.com email60.com emailage.cf emailage.ga emailage.gq emailage.ml emailage.tk emaildienst.de',
  'emailgo.de emailias.com emailigo.de emailinfive.com emaillime.com emailmiser.com emailondeck.com emailproxsy.com emailsensei.com emailtemporanea.com emailtemporanea.net emailtemporar.ro emailtemporario.com.br emailthe.net emailtmp.com emailto.de emailwarden.com emailx.at.hm emailxfer.com emz.net',
  'enterto.com ephemail.net etranquil.com etranquil.net etranquil.org evopo.com explodemail.com express.net.ua eyethink.org fake-box.com fake-mail.cf fake-mail.ga fake-mail.ml fakeinbox.cf fakeinbox.com fakeinbox.ga fakeinbox.info fakeinbox.ml fakeinbox.tk fakeinformation.com',
  'fakemail.fr fakemailgenerator.com fakemailz.com famail.com fastacura.com fastchevy.com fastchrysler.com fastkawasaki.com fastmazda.com fastmitsubishi.com fastnissan.com fastsubaru.com fastsuzuki.com fasttoyota.com fastyamaha.com filzmail.com fizmail.com fleckens.hu flurred.com flyspam.com',
  'footard.com forgetmail.com fornow.eu fr33mail.info frapmail.com front14.org fuckingduh.com fudgerub.com fux0ringduh.com garliclife.com get-mail.cf get-mail.ga get-mail.ml get-mail.tk get1mail.com get2mail.fr getairmail.cf getairmail.com getairmail.ga getairmail.gq',
  'getairmail.ml getairmail.tk getmails.eu getnada.com getonemail.com getonemail.net ghosttexter.de giantmail.de girlsundertheinfluence.com gishpuppy.com gmial.com goemailgo.com gorillaswithdirtyarmpits.com gotmail.com gotmail.net gotmail.org gotti.otherinbox.com gowikibooks.com gowikicampus.com gowikicars.com',
  'grandmamail.com grandmasmail.com great-host.in greensloth.com grr.la gsrv.co.uk guerillamail.biz guerillamail.com guerillamail.de guerillamail.info guerillamail.net guerillamail.org guerillamailblock.com guerrillamail.biz guerrillamail.com guerrillamail.de guerrillamail.info guerrillamail.net guerrillamail.org guerrillamailblock.com',
  'gustr.com h.mintemail.com h8s.org haltospam.com harakirimail.com hat-geld.de hatespam.org hidemail.de hidzz.com hmmail.com hochsitze.com hopemail.biz hotpop.com hulapla.de ieatspam.eu ieatspam.info ihateyoualot.info iheartspam.org imails.info imgof.com',
  'imstations.com inbax.tk inbox.si inboxalias.com inboxclean.com inboxclean.org inboxproxy.com incognitomail.com incognitomail.net incognitomail.org infocom.zp.ua insorg-mail.info instant-mail.de instantemailaddress.com ipoo.org irish2me.com iwi.net jetable.com jetable.fr.nf jetable.net',
  'jetable.org jnxjn.com jourrapide.com junk1e.com junkmail.ga junkmail.gq kasmail.com kaspop.com keepmymail.com killmail.com killmail.net kir.ch.tc klassmaster.com klassmaster.net klzlk.com kulturbetrieb.info kurzepost.de lawlita.com lazyinbox.com letthemeatspam.com',
  'lhsdv.com lifebyfood.com link2mail.net litedrop.com lol.ovpn.to lookugly.com lopl.co.cc lortemail.dk lovemeleaveme.com lr78.com lroid.com lukop.dk m21.cc m4ilweb.info maboard.com mail-filter.com mail-temporaire.fr mail.by mail.mezimages.net mail.zp.ua',
  'mail1a.de mail21.cc mail2rss.org mail333.com mail4trash.com mailbidon.com mailbiz.biz mailblocks.com mailbucket.org mailcat.biz mailcatch.com mailde.de mailde.info maildrop.cc maildx.com maileater.com mailexpire.com mailfa.tk mailforspam.com mailfree.ga',
  'mailfree.gq mailfree.ml mailfreeonline.com mailguard.me mailin8r.com mailinater.com mailinator.com mailinator.gq mailinator.net mailinator.org mailinator.us mailinator2.com mailincubator.com mailismagic.com mailjunk.cf mailjunk.ga mailjunk.gq mailjunk.ml mailjunk.tk mailmate.com',
  'mailme.gq mailme.ir mailme.lv mailme24.com mailmetrash.com mailmoat.com mailms.com mailnator.com mailnesia.com mailnull.com mailorg.org mailpick.biz mailproxsy.com mailquack.com mailrock.biz mailscrap.com mailseal.de mailshell.com mailsiphon.com mailslapping.com',
  'mailslite.com mailtemp.info mailtome.de mailtothis.com mailtrash.net mailtv.net mailtv.tv mailzilla.com mailzilla.org makemeknow.com mciek.com mega.zik.dj meinspamschutz.de meltmail.com messagebeamer.de mezimages.net mfsa.ru mierdamail.com migmail.pl migumail.com',
  'mintemail.com mjukglass.nu moakt.com mobi.web.id mobileninja.co.uk moburl.com mohmal.com moncourrier.fr.nf monemail.fr.nf monmail.fr.nf monumentmail.com ms9.mailslite.com msa.minsmail.com mt2009.com mt2014.com mt2015.com mx0.wwwnew.eu my10minutemail.com mycard.net.ua mycleaninbox.net',
  'myemailboxy.com mymail-in.net mymailoasis.com mynetstore.de mypack.net mypartyclip.de myphantomemail.com mysamp.de myspaceinc.com myspaceinc.net myspaceinc.org myspacepimpedup.com myspamless.com mytemp.email mytempemail.com mytempmail.com mytrashmail.com nada.email nada.ltd neomailbox.com',
  'nepwk.com nervmich.net nervtmich.net netmails.com netmails.net netzidiot.de neverbox.com nice-4u.com nmail.cf no-spam.ws nobugmail.com nobulk.com nobuma.com noclickemail.com nogmailspam.info nomail.pw nomail.xl.cx nomail2me.com nomorespamemails.com nospam.ze.tc',
  'nospam4.us nospamfor.us nospammail.net nospamthanks.info notmailinator.com nowmymail.com nurfuerspam.de nus.edu.sg nwldx.com objectmail.com obobbo.com odnorazovoe.ru one-time.email oneoffemail.com onewaymail.com onlatedotcom.info online.ms oopi.org opayq.com ordinaryamerican.net',
  'otherinbox.com ourklips.com outlawspam.com ovpn.to owlpic.com pancakemail.com paplease.com pcusers.otherinbox.com pepbot.com pjjkp.com plexolan.de poczta.onet.pl politikerclub.de poofy.org pookmail.com privacy.net privatdemail.net proxymail.eu prtnx.com putthisinyourspamdatabase.com',
  'qq.com quickinbox.com quickmail.nl rcpt.at reallymymail.com realtyalerts.ca recode.me reconmail.com recyclemail.dk regbypass.com regbypass.comsafe-mail.net rejectmail.com reliable-mail.com rklips.com rmqkr.net royal.net rppkn.com rtrtr.com s0ny.net safe-mail.net',
  'safersignup.de safetymail.info safetypost.de sandelf.de saynotospams.com schafmail.de schrott-email.de secretemail.de secure-mail.biz selfdestructingmail.com sendspamhere.com sharklasers.com shieldemail.com shiftmail.com shitmail.me shitmail.org shitware.nl shmeriously.com shortmail.net sibmail.com',
  'sinnlos-mail.de siteposter.net skeefmail.com slaskpost.se slapme.com slopsbox.com slowslow.de smashmail.de smailpro.com smellfear.com snakemail.com sneakemail.com sneakmail.de snkmail.com sofimail.com sofort-mail.de sogetthis.com sohu.com solenv.com soodonims.com',
  'spam.la spam.su spam4.me spamail.de spamarrest.com spamavert.com spambob.com spambob.net spambob.org spambog.com spambog.de spambog.ru spambox.info spambox.irishspringrealty.com spambox.us spamcannon.com spamcannon.net spamcero.com spamcon.org spamcorptastic.com',
  'spamcowboy.com spamcowboy.net spamcowboy.org spamday.com spamex.com spamfree.eu spamfree24.com spamfree24.de spamfree24.eu spamfree24.info spamfree24.net spamfree24.org spamgoes.in spamgourmet.com spamgourmet.net spamgourmet.org spamherelots.com spamhereplease.com spamhole.com spamify.com',
  'spaminator.de spamkill.info spaml.com spaml.de spammotel.com spamobox.com spamoff.de spamslicer.com spamspot.com spamstack.net spamthis.co.uk spamthisplease.com spamtrail.com spamtroll.net speed.1s.fr spoofmail.de stuffmail.de super-auswahl.de supergreatmail.com supermailer.jp',
  'superrito.com superstachel.de suremail.info talkinator.com tapchicuoihoi.com teewars.org teleworm.com teleworm.us temp-mail.com temp-mail.de temp-mail.io temp-mail.org temp-mail.ru temp.emeraldwebmail.com temp.headstrong.de tempail.com tempalias.com tempe-mail.com tempemail.biz tempemail.co.za',
  'tempemail.com tempemail.net tempinbox.co.uk tempinbox.com tempmail.co tempmail.de tempmail.eu tempmail.it tempmail.net tempmail.us tempmail2.com tempmaildemo.com tempmailer.com tempmailer.de tempomail.fr temporarily.de temporarioemail.com.br temporaryemail.net temporaryemail.us temporaryforwarding.com',
  'temporaryinbox.com temporarymailaddress.com tempr.email tempsky.com tempthe.net thankyou2010.com thc.st thelimestones.com thisisnotmyrealemail.com thismail.net throwam.com throwawayemailaddress.com throwaway.email tilien.com tmail.ws tmailinator.com toiea.com tradermail.info trash-amil.com trash-mail.at',
  'trash-mail.cf trash-mail.com trash-mail.de trash-mail.ga trash-mail.gq trash-mail.ml trash-mail.tk trash2009.com trash2010.com trash2011.com trashdevil.com trashdevil.de trashemail.de trashmail.at trashmail.com trashmail.de trashmail.me trashmail.net trashmail.org trashmail.ws',
  'trashmailer.com trashymail.com trashymail.net trayna.com trbvm.com trialmail.de trickmail.net trillianpro.com tryalert.com turual.com twinmail.de tyldd.com uggsrock.com umail.net uplipht.com uroid.com us.af venompen.com veryrealemail.com viditag.com',
  'viewcastmedia.com viewcastmedia.net viewcastmedia.org viralplays.com vpn.st vsimcard.com vubby.com wasteland.rfc822.org webemail.me weg-werf-email.de wegwerf-emails.de wegwerfadresse.de wegwerfemail.com wegwerfemail.de wegwerfmail.de wegwerfmail.info wegwerfmail.net wegwerfmail.org wh4f.org whyspam.me',
  'willhackforfood.biz willselfdestruct.com winemaven.info wronghead.com wuzup.net wuzupmail.net www.e4ward.com www.gishpuppy.com www.mailinator.com wwwnew.eu x.ip6.li xagloo.com xemaps.com xents.com xmaily.com xoxy.net yep.it yogamaven.com yopmail.com yopmail.fr',
  'yopmail.net yourdomain.com yp.to yuurok.com z1p.biz za.com zehnminuten.de zehnminutenmail.de zippymail.info zoaxe.com zoemail.net zoemail.org zomg.info',
].join(' ');

export const DISPOSABLE_EMAIL_DOMAINS = new Set(DISPOSABLE_DOMAINS_RAW.split(/\s+/).filter(Boolean));
export const DISPOSABLE_DOMAIN_COUNT = DISPOSABLE_EMAIL_DOMAINS.size;

const ROLE_ACCOUNTS = new Set([
  'admin', 'administrator', 'abuse', 'alerts', 'billing', 'careers', 'compliance', 'contact',
  'devops', 'finance', 'hello', 'help', 'helpdesk', 'hostmaster', 'hr', 'info', 'jobs', 'legal',
  'mail', 'mailer-daemon', 'marketing', 'news', 'newsletter', 'no-reply', 'noreply', 'notifications',
  'office', 'ops', 'orders', 'postmaster', 'press', 'privacy', 'root', 'sales', 'security',
  'service', 'support', 'sysadmin', 'team', 'webmaster',
]);

const FREE_EMAIL_PROVIDERS = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
  'yahoo.com', 'yahoo.co.jp', 'yahoo.co.uk', 'icloud.com', 'me.com', 'mac.com',
  'proton.me', 'protonmail.com', 'naver.com', 'daum.net', 'kakao.com', 'hanmail.net',
  'aol.com', 'gmx.com', 'gmx.de', 'zoho.com', 'yandex.com', 'yandex.ru', 'fastmail.com', 'hey.com',
]);

const TYPO_DOMAIN_SUGGESTIONS = {
  'gmial.com': 'gmail.com',
  'gmal.com': 'gmail.com',
  'gmai.com': 'gmail.com',
  'gmail.co': 'gmail.com',
  'gmail.con': 'gmail.com',
  'gnail.com': 'gmail.com',
  'gamil.com': 'gmail.com',
  'hotmial.com': 'hotmail.com',
  'hotmal.com': 'hotmail.com',
  'outlok.com': 'outlook.com',
  'outllok.com': 'outlook.com',
  'yaho.com': 'yahoo.com',
  'yahooo.com': 'yahoo.com',
  'yhoo.com': 'yahoo.com',
  'icoud.com': 'icloud.com',
  'iclud.com': 'icloud.com',
  'protonmial.com': 'protonmail.com',
  'navre.com': 'naver.com',
  'nvaer.com': 'naver.com',
};

const EMAIL_RFC_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

export async function verifyEmailDeliverability({ email } = {}) {
  const started = Date.now();
  if (typeof email !== 'string' || !email.trim() || email.length > 320) {
    throw new InputValidationError('A valid email address string (<=320 chars) is required.', 'INVALID_EMAIL');
  }
  const normalized = email.trim().toLowerCase();
  const atIdx = normalized.lastIndexOf('@');
  const localPart = atIdx > 0 ? normalized.slice(0, atIdx) : '';
  const domain = atIdx > 0 ? normalized.slice(atIdx + 1) : '';
  const tld = domain.includes('.') ? domain.split('.').pop() : '';

  const syntaxValid =
    EMAIL_RFC_RE.test(normalized) &&
    domain.length <= 253 &&
    !localPart.startsWith('.') &&
    !localPart.endsWith('.') &&
    !localPart.includes('..') &&
    /^[a-z]{2,24}$/.test(tld);

  const isDisposable = DISPOSABLE_EMAIL_DOMAINS.has(domain);
  const isRoleAccount = ROLE_ACCOUNTS.has(localPart.split('+')[0]);
  const isFreeProvider = FREE_EMAIL_PROVIDERS.has(domain);
  const suggestedTypoFix = TYPO_DOMAIN_SUGGESTIONS[domain] ? `${localPart}@${TYPO_DOMAIN_SUGGESTIONS[domain]}` : null;

  if (!syntaxValid) {
    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      email: normalized,
      localPart,
      domain,
      syntaxValid: false,
      deliverableLikely: false,
      isDisposable,
      isRoleAccount,
      isFreeProvider,
      suggestedTypoFix,
      mxValid: false,
      mxRecords: [],
      hasSpf: false,
      spfRecord: null,
      hasDmarc: false,
      dmarcPolicy: null,
      dmarcRecord: null,
      score: 0,
      riskLevel: 'high',
      reasons: ['Invalid RFC 5322 email syntax'],
      disposableBlocklistSize: DISPOSABLE_DOMAIN_COUNT,
    };
  }

  return withEdgeCache(`email-verify:${normalized}`, 300, async () => {
    const [mxRes, txtRes, dmarcRes] = await Promise.all([
      queryCloudflareDoh(domain, 'MX'),
      queryCloudflareDoh(domain, 'TXT'),
      queryCloudflareDoh(`_dmarc.${domain}`, 'TXT'),
    ]);

    const mxAnswers = Array.isArray(mxRes.data?.Answer) ? mxRes.data.Answer : [];
    const mxRecords = mxAnswers
      .filter((a) => a.type === 15 && typeof a.data === 'string')
      .map((a) => {
        const parts = a.data.trim().split(/\s+/);
        const priority = Number(parts[0]);
        const exchange = (parts[1] || '').replace(/\.$/, '').toLowerCase();
        return { priority: Number.isFinite(priority) ? priority : 0, exchange };
      })
      .sort((a, b) => a.priority - b.priority);

    const isNullMx = mxRecords.length === 1 && mxRecords[0].priority === 0 && mxRecords[0].exchange === '';
    const mxValid = mxRecords.length > 0 && !isNullMx;

    const cleanTxt = (ans) =>
      (Array.isArray(ans) ? ans : [])
        .filter((a) => a.type === 16 && typeof a.data === 'string')
        .map((a) => a.data.replace(/^"|"$/g, '').replace(/"\s*"/g, ''));

    const txtList = cleanTxt(txtRes.data?.Answer);
    const dmarcList = cleanTxt(dmarcRes.data?.Answer);
    const spfRecord = txtList.find((t) => /^v=spf1\b/i.test(t)) || null;
    const dmarcRecord = dmarcList.find((t) => /^v=DMARC1\b/i.test(t)) || null;
    const dmarcPolicyMatch = dmarcRecord ? dmarcRecord.match(/\bp=(none|quarantine|reject)\b/i) : null;
    const dmarcPolicy = dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : null;
    const hasSpf = Boolean(spfRecord);
    const hasDmarc = Boolean(dmarcRecord);

    let score = 20; // valid syntax
    const reasons = [];
    if (mxValid) {
      score += 45;
    } else if (isNullMx) {
      reasons.push('Domain publishes RFC 7505 Null MX (explicitly refuses mail)');
    } else {
      reasons.push('No valid MX records found for domain');
    }
    if (hasSpf) score += 15;
    else reasons.push('Missing SPF TXT record');
    if (hasDmarc) score += 15;
    else reasons.push('Missing DMARC policy record');
    if (!isRoleAccount) score += 5;
    else reasons.push('Role-based inbox address');

    if (isDisposable) {
      score = Math.min(score, 15);
      reasons.push('Disposable/temporary email domain detected');
    }
    if (suggestedTypoFix) {
      score = Math.min(score, 25);
      reasons.push(`Likely domain typo; did you mean ${suggestedTypoFix}?`);
    }

    score = Math.min(100, Math.max(0, score));
    const deliverableLikely = syntaxValid && mxValid && !isDisposable && !suggestedTypoFix;
    const riskLevel = !deliverableLikely || score < 40 ? 'high' : isRoleAccount || score < 75 ? 'medium' : 'low';

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      email: normalized,
      localPart,
      domain,
      syntaxValid,
      deliverableLikely,
      isDisposable,
      isRoleAccount,
      isFreeProvider,
      suggestedTypoFix,
      mxValid,
      mxRecords: mxRecords.slice(0, 8),
      hasSpf,
      spfRecord,
      hasDmarc,
      dmarcPolicy,
      dmarcRecord,
      score,
      riskLevel,
      reasons,
      disposableBlocklistSize: DISPOSABLE_DOMAIN_COUNT,
    };
  });
}

// ============================================================================
// 3. /v1/evm-wallet-gas-intel ($0.002) — Base / Ethereum / Arbitrum JSON-RPC
// ============================================================================
const EVM_RPC_CONFIG = {
  base: {
    name: 'Base',
    chainId: 8453,
    nativeSymbol: 'ETH',
    rpcs: [
      'https://base-rpc.publicnode.com',
      'https://base.drpc.org',
      'https://base.meowrpc.com',
      'https://base.public.blockpi.network/v1/rpc/public',
      'https://base-pokt.nodies.app',
      'https://mainnet.base.org',
    ],
    usdcContract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  },
  ethereum: {
    name: 'Ethereum',
    chainId: 1,
    nativeSymbol: 'ETH',
    rpcs: [
      'https://ethereum-rpc.publicnode.com',
      'https://eth.drpc.org',
      'https://eth.meowrpc.com',
      'https://ethereum.public.blockpi.network/v1/rpc/public',
      'https://eth-pokt.nodies.app',
    ],
    usdcContract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  },
  arbitrum: {
    name: 'Arbitrum One',
    chainId: 42161,
    nativeSymbol: 'ETH',
    rpcs: [
      'https://arbitrum-one-rpc.publicnode.com',
      'https://arbitrum.drpc.org',
      'https://arb1.arbitrum.io/rpc',
      'https://arbitrum.meowrpc.com',
      'https://arb-pokt.nodies.app',
    ],
    usdcContract: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
  },
};

function hexToBigInt(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hex)) return 0n;
  return BigInt(hex);
}

function weiToGwei(weiBig) {
  return roundNum(Number(weiBig) / 1e9, 6);
}

function weiToEth(weiBig) {
  const whole = weiBig / 1000000000000000000n;
  const frac = Number(weiBig % 1000000000000000000n) / 1e18;
  return roundNum(Number(whole) + frac, 8);
}

async function querySingleEvmChain(chainKey, address) {
  const cfg = EVM_RPC_CONFIG[chainKey];
  const calls = [
    { jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] },
    { jsonrpc: '2.0', id: 2, method: 'eth_gasPrice', params: [] },
    { jsonrpc: '2.0', id: 3, method: 'eth_maxPriorityFeePerGas', params: [] },
    { jsonrpc: '2.0', id: 4, method: 'eth_getBlockByNumber', params: ['latest', false] },
  ];
  if (address) {
    const padded = address.toLowerCase().replace(/^0x/, '').padStart(64, '0');
    calls.push(
      { jsonrpc: '2.0', id: 5, method: 'eth_getBalance', params: [address, 'latest'] },
      { jsonrpc: '2.0', id: 6, method: 'eth_getTransactionCount', params: [address, 'latest'] },
      { jsonrpc: '2.0', id: 7, method: 'eth_getCode', params: [address, 'latest'] },
      { jsonrpc: '2.0', id: 8, method: 'eth_call', params: [{ to: cfg.usdcContract, data: `0x70a08231${padded}` }, 'latest'] }
    );
  }

  let rpcUsed = cfg.rpcs[0];
  let rpcRes = null;
  for (const rpcUrl of cfg.rpcs) {
    rpcUsed = rpcUrl;
    const res = await fetchJson(
      rpcUrl,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0' },
        body: JSON.stringify(calls),
      },
      3800
    );
    if (res.ok && Array.isArray(res.data)) {
      const hasBlock = res.data.some((item) => item && item.id === 1 && typeof item.result === 'string' && item.result.startsWith('0x'));
      if (hasBlock) {
        rpcRes = res.data;
        break;
      }
    }
  }

  if (!rpcRes) {
    for (const rpcUrl of cfg.rpcs.slice(0, 3)) {
      const singleResults = await Promise.all(
        calls.map((c) =>
          fetchJson(
            rpcUrl,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0' },
              body: JSON.stringify(c),
            },
            3500
          )
        )
      );
      const unwrapped = singleResults
        .filter((r) => r.ok && r.data && typeof r.data === 'object' && r.data.result !== undefined)
        .map((r) => r.data);
      const hasBlock = unwrapped.some((item) => item.id === 1 && typeof item.result === 'string' && item.result.startsWith('0x'));
      if (hasBlock) {
        rpcUsed = rpcUrl;
        rpcRes = unwrapped;
        break;
      }
    }
  }

  if (!rpcRes) {
    return {
      chain: chainKey,
      name: cfg.name,
      chainId: cfg.chainId,
      rpcHealthy: false,
      error: 'RPC upstream unavailable or timed out',
    };
  }

  const byId = new Map(rpcRes.map((item) => [item.id, item.result]));
  const blockNumber = Number(hexToBigInt(byId.get(1)));
  const gasPriceWei = hexToBigInt(byId.get(2));
  const priorityWei = hexToBigInt(byId.get(3));
  const latestBlock = byId.get(4) || {};
  const baseFeeWei = hexToBigInt(latestBlock.baseFeePerGas || byId.get(2));
  const blockTs = latestBlock.timestamp ? new Date(Number(hexToBigInt(latestBlock.timestamp)) * 1000).toISOString() : null;

  const baseFeeGwei = weiToGwei(baseFeeWei);
  const priorityGwei = weiToGwei(priorityWei);
  const gasPriceGwei = weiToGwei(gasPriceWei);
  const standardMaxFeeGwei = roundNum((baseFeeGwei || 0) * 1.25 + (priorityGwei || 0), 6);
  const fastMaxFeeGwei = roundNum((baseFeeGwei || 0) * 1.5 + (priorityGwei || 0) * 1.5, 6);
  const estimatedTransferEth = roundNum(((gasPriceGwei || 0) * 21000) / 1e9, 10);

  let wallet = null;
  if (address) {
    const nativeWei = hexToBigInt(byId.get(5));
    const nonce = Number(hexToBigInt(byId.get(6)));
    const codeHex = typeof byId.get(7) === 'string' ? byId.get(7) : '0x';
    const usdcRaw = hexToBigInt(byId.get(8));
    const bytecodeSizeBytes = codeHex.length > 2 ? Math.floor((codeHex.length - 2) / 2) : 0;
    const isContract = bytecodeSizeBytes > 0;
    const lowerCode = codeHex.toLowerCase();
    const likelyProxy =
      isContract &&
      (lowerCode.includes('363d3d373d3d3d363d73') ||
        (bytecodeSizeBytes <= 200 && lowerCode.includes('f4')));

    wallet = {
      address: address.toLowerCase(),
      nativeSymbol: cfg.nativeSymbol,
      nativeBalanceEth: weiToEth(nativeWei),
      nativeBalanceWei: nativeWei.toString(),
      usdcContract: cfg.usdcContract,
      usdcBalance: roundNum(Number(usdcRaw) / 1e6, 6),
      nonce,
      accountType: isContract ? 'SMART_CONTRACT' : 'EOA',
      bytecodeSizeBytes,
      likelyProxy,
    };
  }

  return {
    chain: chainKey,
    name: cfg.name,
    chainId: cfg.chainId,
    rpcHealthy: true,
    rpcSource: new URL(rpcUsed).hostname,
    blockNumber,
    blockTimestamp: blockTs,
    gas: {
      gasPriceGwei,
      baseFeeGwei,
      maxPriorityFeeGwei: priorityGwei,
      suggestedMaxFeeGwei: { standard: standardMaxFeeGwei, fast: fastMaxFeeGwei },
      estimatedTransferGasUnits: 21000,
      estimatedTransferEth,
    },
    wallet,
  };
}

export async function getEvmWalletGasIntel({ chain = 'base', address = null } = {}) {
  const started = Date.now();
  const rawChain = String(chain || 'base').trim().toLowerCase();
  const chainAlias = rawChain === 'eth' ? 'ethereum' : rawChain === 'arb' ? 'arbitrum' : rawChain;
  const targetChains = chainAlias === 'all' ? ['base', 'ethereum', 'arbitrum'] : [chainAlias];

  for (const c of targetChains) {
    if (!EVM_RPC_CONFIG[c]) {
      throw new InputValidationError(`Unsupported chain "${chain}". Expected "base", "ethereum", "arbitrum", or "all".`, 'INVALID_CHAIN');
    }
  }

  const cleanAddress = address !== null && address !== undefined && String(address).trim() !== '' ? String(address).trim() : null;
  if (cleanAddress && !EVM_ADDR_RE.test(cleanAddress)) {
    throw new InputValidationError('Invalid EVM wallet address. Expected 42-char 0x hex address.', 'INVALID_ADDRESS');
  }

  return withEdgeCache(`evm-gas:${chainAlias}:${(cleanAddress || 'gas-only').toLowerCase()}`, 15, async () => {
    const results = await Promise.all(targetChains.map((c) => querySingleEvmChain(c, cleanAddress)));
    const primary = results[0];
    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      chain: chainAlias,
      chainId: targetChains.length === 1 ? primary.chainId : null,
      blockNumber: targetChains.length === 1 ? primary.blockNumber : null,
      blockTimestamp: targetChains.length === 1 ? primary.blockTimestamp : null,
      gas: targetChains.length === 1 ? primary.gas : null,
      wallet: targetChains.length === 1 ? primary.wallet : null,
      chains: Object.fromEntries(results.map((r) => [r.chain, r])),
    };
  });
}

// ============================================================================
// 4. /v1/crypto-funding-pulse ($0.003) — Hyperliquid + OKX + Fear & Greed
// ============================================================================
export async function getCryptoFundingPulse({ symbol = null, limit = 10 } = {}) {
  const started = Date.now();
  const cleanSym = symbol ? String(symbol).trim().toUpperCase().replace(/[^A-Z0-9]/g, '') : null;
  const clampedLimit = Math.min(25, Math.max(1, Number(limit) || 10));

  return withEdgeCache(`funding-pulse:${cleanSym || 'all'}:${clampedLimit}`, 30, async () => {
    const okxSymbols = Array.from(new Set(['BTC', 'ETH', 'SOL', ...(cleanSym ? [cleanSym] : [])])).slice(0, 4);

    const [hlRes, fngRes, ...okxResponses] = await Promise.all([
      fetchJson('https://api.hyperliquid.xyz/info', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'metaAndAssetCtxs' }),
      }),
      fetchJson('https://api.alternative.me/fng/?limit=1'),
      ...okxSymbols.map((s) =>
        fetchJson(`https://www.okx.com/api/v5/public/funding-rate?instId=${encodeURIComponent(`${s}-USDT-SWAP`)}`)
      ),
    ]);

    const perps = [];
    if (hlRes.ok && Array.isArray(hlRes.data) && Array.isArray(hlRes.data[0]?.universe) && Array.isArray(hlRes.data[1])) {
      const universe = hlRes.data[0].universe;
      const ctxs = hlRes.data[1];
      for (let i = 0; i < Math.min(universe.length, ctxs.length); i++) {
        const u = universe[i];
        const c = ctxs[i];
        const hourlyRate = Number(c?.funding);
        const markPx = Number(c?.markPx);
        const oiCoins = Number(c?.openInterest);
        const vol24h = Number(c?.dayNtlVlm);
        if (!u?.name || !Number.isFinite(hourlyRate) || !Number.isFinite(markPx)) continue;
        perps.push({
          symbol: String(u.name).toUpperCase(),
          markPriceUsd: roundNum(markPx, 6),
          oraclePriceUsd: roundNum(Number(c?.oraclePx), 6),
          fundingHourlyPct: roundNum(hourlyRate * 100, 6),
          annualizedAprPct: roundNum(hourlyRate * 24 * 365 * 100, 2),
          openInterestUsd: roundNum(oiCoins * markPx, 2),
          volume24hUsd: roundNum(vol24h, 2),
          maxLeverage: u.maxLeverage ?? null,
        });
      }
    }

    const perpBySym = new Map(perps.map((p) => [p.symbol, p]));
    const okxMap = new Map();
    okxSymbols.forEach((s, idx) => {
      const row = okxResponses[idx]?.ok ? okxResponses[idx]?.data?.data?.[0] : null;
      if (row && Number.isFinite(Number(row.fundingRate))) {
        const rate8h = Number(row.fundingRate);
        okxMap.set(s, {
          instId: row.instId,
          funding8hPct: roundNum(rate8h * 100, 6),
          annualizedAprPct: roundNum(rate8h * 3 * 365 * 100, 2),
          nextFundingTime: row.fundingTime ? new Date(Number(row.fundingTime)).toISOString() : null,
        });
      }
    });

    const crossVenueArb = okxSymbols
      .map((s) => {
        const hl = perpBySym.get(s) || null;
        const okx = okxMap.get(s) || null;
        if (!hl && !okx) return null;
        const spread = hl && okx ? roundNum(hl.annualizedAprPct - okx.annualizedAprPct, 2) : null;
        return {
          symbol: s,
          markPriceUsd: hl?.markPriceUsd ?? null,
          openInterestUsd: hl?.openInterestUsd ?? null,
          hyperliquidHourlyPct: hl?.fundingHourlyPct ?? null,
          hyperliquidAprPct: hl?.annualizedAprPct ?? null,
          okx8hPct: okx?.funding8hPct ?? null,
          okxAprPct: okx?.annualizedAprPct ?? null,
          annualizedSpreadPct: spread,
          arbBias: spread === null ? null : spread > 0 ? 'SHORT_HL_LONG_OKX' : 'LONG_HL_SHORT_OKX',
        };
      })
      .filter(Boolean);

    const liquidPerps = perps.filter((p) => (p.openInterestUsd || 0) >= 100000);
    const pool = liquidPerps.length >= clampedLimit ? liquidPerps : perps;
    const topPositiveFunding = [...pool].sort((a, b) => b.annualizedAprPct - a.annualizedAprPct).slice(0, clampedLimit);
    const topNegativeFunding = [...pool].sort((a, b) => a.annualizedAprPct - b.annualizedAprPct).slice(0, clampedLimit);

    const fngRow = fngRes.ok ? fngRes.data?.data?.[0] : null;
    const sentiment = fngRow
      ? {
          index: 'Crypto Fear & Greed Index',
          value: Number(fngRow.value),
          classification: fngRow.value_classification || null,
          updatedAt: fngRow.timestamp ? new Date(Number(fngRow.timestamp) * 1000).toISOString() : null,
        }
      : null;

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      sentiment,
      symbolDetail: cleanSym ? crossVenueArb.find((c) => c.symbol === cleanSym) || perpBySym.get(cleanSym) || null : null,
      crossVenueArb,
      topPositiveFunding,
      topNegativeFunding,
      totalPerpsTracked: perps.length,
      sources: {
        hyperliquid: hlRes.ok,
        okx: okxMap.size > 0,
        fearAndGreed: Boolean(sentiment),
      },
    };
  });
}

// ============================================================================
// 5. /v1/crypto-news-digest ($0.001) — CoinTelegraph + CoinDesk + Google News
// ============================================================================
const BULLISH_TERMS = [
  'surge', 'surges', 'rally', 'rallies', 'breakout', 'inflow', 'inflows', 'approval', 'approved',
  'etf', 'adoption', 'record high', 'all-time high', 'ath', 'bullish', 'soar', 'soars', 'gain',
  'gains', 'jump', 'jumps', 'partnership', 'launch', 'launches', 'upgrade', 'milestone', 'buy',
];
const BEARISH_TERMS = [
  'hack', 'hacked', 'exploit', 'exploited', 'crash', 'crashes', 'plunge', 'plunges', 'outflow',
  'outflows', 'lawsuit', 'sued', 'bankruptcy', 'rug', 'drain', 'drained', 'bearish', 'drop',
  'drops', 'slump', 'ban', 'banned', 'sanction', 'sanctions', 'fraud', 'scam', 'liquidation', 'selloff',
];

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/\s+/g, ' ')
    .trim();
}

function parseRssItems(xml, sourceName) {
  if (!xml || typeof xml !== 'string') return [];
  const items = [];
  const itemRe = /<item\b[^>]*>([\s\S]*?)<\/item>/gi;
  let m;
  while ((m = itemRe.exec(xml)) !== null) {
    const block = m[1];
    const getTag = (tag) => {
      const tm = block.match(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i'));
      return tm ? decodeXmlEntities(tm[1]) : '';
    };
    const title = getTag('title');
    const link = getTag('link');
    const pubDateRaw = getTag('pubDate') || getTag('dc:date');
    const summary = getTag('description').slice(0, 260);
    if (!title || !link) continue;
    const parsedTime = Date.parse(pubDateRaw);
    const publishedAt = Number.isFinite(parsedTime) ? new Date(parsedTime).toISOString() : null;
    items.push({ title, url: link, source: sourceName, publishedAt, summary, _ts: Number.isFinite(parsedTime) ? parsedTime : 0 });
  }
  return items;
}

function scoreArticleSentiment(title, summary) {
  const haystack = `${title} ${summary}`.toLowerCase();
  let bull = 0;
  let bear = 0;
  const matched = [];
  for (const w of BULLISH_TERMS) {
    if (haystack.includes(w)) { bull += 1; matched.push(`+${w}`); }
  }
  for (const w of BEARISH_TERMS) {
    if (haystack.includes(w)) { bear += 1; matched.push(`-${w}`); }
  }
  const sentiment = bull > bear ? 'bullish' : bear > bull ? 'bearish' : 'neutral';
  const total = bull + bear;
  const sentimentScore = total === 0 ? 0 : roundNum((bull - bear) / total, 2);
  return { sentiment, sentimentScore, matchedKeywords: matched.slice(0, 6) };
}

export async function getCryptoNewsDigest({ query = '', limit = 15, sentiment = 'all' } = {}) {
  const started = Date.now();
  const cleanQuery = String(query || '').trim().slice(0, 100);
  const clampedLimit = Math.min(30, Math.max(1, Number(limit) || 15));
  const sentimentFilter = String(sentiment || 'all').trim().toLowerCase();

  return withEdgeCache(`crypto-news:${cleanQuery.toLowerCase()}:${clampedLimit}:${sentimentFilter}`, 180, async () => {
    const tasks = [
      fetchText('https://cointelegraph.com/rss', { headers: { 'User-Agent': WEBIN_UA } }).then((r) => ({ name: 'CoinTelegraph', ...r })),
      fetchText('https://www.coindesk.com/arc/outboundfeeds/rss/', { headers: { 'User-Agent': WEBIN_UA } }).then((r) => ({ name: 'CoinDesk', ...r })),
    ];
    if (cleanQuery) {
      const gUrl = `https://news.google.com/rss/search?q=${encodeURIComponent(`${cleanQuery} crypto OR bitcoin`)}&hl=en-US&gl=US&ceid=US:en`;
      tasks.push(fetchText(gUrl, { headers: { 'User-Agent': WEBIN_UA } }).then((r) => ({ name: 'GoogleNews', ...r })));
    }

    const feedResults = await Promise.all(tasks);
    const rawArticles = [];
    const sourcesQueried = {};
    for (const f of feedResults) {
      sourcesQueried[f.name] = f.ok;
      if (f.ok) rawArticles.push(...parseRssItems(f.text, f.name));
    }

    const seen = new Set();
    const qLower = cleanQuery.toLowerCase();
    const deduped = [];
    for (const item of rawArticles) {
      const fp = item.title.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 48);
      if (!fp || seen.has(fp)) continue;
      seen.add(fp);
      if (qLower && item.source !== 'GoogleNews') {
        const match = item.title.toLowerCase().includes(qLower) || item.summary.toLowerCase().includes(qLower);
        if (!match) continue;
      }
      const tag = scoreArticleSentiment(item.title, item.summary);
      if (sentimentFilter !== 'all' && tag.sentiment !== sentimentFilter) continue;
      deduped.push({
        title: item.title,
        url: item.url,
        source: item.source,
        publishedAt: item.publishedAt,
        summary: item.summary,
        sentiment: tag.sentiment,
        sentimentScore: tag.sentimentScore,
        matchedKeywords: tag.matchedKeywords,
        _ts: item._ts,
      });
    }

    deduped.sort((a, b) => b._ts - a._ts);
    const articles = deduped.slice(0, clampedLimit).map(({ _ts, ...rest }) => rest);

    let bullishCount = 0;
    let bearishCount = 0;
    let neutralCount = 0;
    for (const a of articles) {
      if (a.sentiment === 'bullish') bullishCount += 1;
      else if (a.sentiment === 'bearish') bearishCount += 1;
      else neutralCount += 1;
    }
    const overallTone = bullishCount > bearishCount ? 'bullish' : bearishCount > bullishCount ? 'bearish' : 'neutral';

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      query: cleanQuery || null,
      articleCount: articles.length,
      sentimentSummary: { bullishCount, bearishCount, neutralCount, overallTone },
      articles,
      sourcesQueried,
    };
  });
}

// ============================================================================
// 6. /v1/weather-alerts ($0.002) — Open-Meteo Geocoding/Forecast + NOAA/NWS
// ============================================================================
const WMO_WEATHER_CODES = {
  0: 'Clear sky', 1: 'Mainly clear', 2: 'Partly cloudy', 3: 'Overcast',
  45: 'Fog', 48: 'Depositing rime fog', 51: 'Light drizzle', 53: 'Moderate drizzle',
  55: 'Dense drizzle', 61: 'Slight rain', 63: 'Moderate rain', 65: 'Heavy rain',
  66: 'Light freezing rain', 67: 'Heavy freezing rain', 71: 'Slight snow',
  73: 'Moderate snow', 75: 'Heavy snow', 77: 'Snow grains', 80: 'Slight rain showers',
  81: 'Moderate rain showers', 82: 'Violent rain showers', 85: 'Slight snow showers',
  86: 'Heavy snow showers', 95: 'Thunderstorm', 96: 'Thunderstorm with slight hail',
  99: 'Thunderstorm with heavy hail',
};

function isRoughlyUsCoords(lat, lon) {
  return lat >= 18 && lat <= 72 && lon >= -180 && lon <= -65;
}

export async function getWeatherAlerts({ city = null, lat = null, lon = null, days = 7 } = {}) {
  const started = Date.now();
  const hasLat = lat !== null && lat !== undefined && String(lat).trim() !== '';
  const hasLon = lon !== null && lon !== undefined && String(lon).trim() !== '';
  const cleanCity = typeof city === 'string' && city.trim() ? city.trim().slice(0, 100) : null;
  const clampedDays = Math.min(7, Math.max(1, Number(days) || 7));

  let resolvedLat = null;
  let resolvedLon = null;
  if (hasLat || hasLon) {
    resolvedLat = Number(lat);
    resolvedLon = Number(lon);
    if (!Number.isFinite(resolvedLat) || !Number.isFinite(resolvedLon) || resolvedLat < -90 || resolvedLat > 90 || resolvedLon < -180 || resolvedLon > 180) {
      throw new InputValidationError('Invalid coordinates: lat must be [-90, 90] and lon must be [-180, 180].', 'INVALID_COORDINATES');
    }
  } else if (!cleanCity) {
    throw new InputValidationError('Provide either a "city" name or numeric "lat" and "lon" coordinates.', 'MISSING_LOCATION');
  }

  const cacheKey = cleanCity ? `weather:city:${cleanCity.toLowerCase()}:${clampedDays}` : `weather:pt:${resolvedLat.toFixed(3)},${resolvedLon.toFixed(3)}:${clampedDays}`;

  return withEdgeCache(cacheKey, 300, async () => {
    let locInfo = { name: cleanCity || `${resolvedLat.toFixed(3)}, ${resolvedLon.toFixed(3)}`, country: null, countryCode: null, admin1: null, lat: resolvedLat, lon: resolvedLon, timezone: null };

    if (resolvedLat === null || resolvedLon === null) {
      const geoRes = await fetchJson(`https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(cleanCity)}&count=1&language=en&format=json`);
      const hit = geoRes.ok && Array.isArray(geoRes.data?.results) ? geoRes.data.results[0] : null;
      if (!hit) {
        throw new InputValidationError(`Location not found for city "${cleanCity}".`, 'LOCATION_NOT_FOUND');
      }
      resolvedLat = Number(hit.latitude);
      resolvedLon = Number(hit.longitude);
      locInfo = {
        name: hit.name,
        country: hit.country || null,
        countryCode: hit.country_code || null,
        admin1: hit.admin1 || null,
        lat: roundNum(resolvedLat, 4),
        lon: roundNum(resolvedLon, 4),
        timezone: hit.timezone || null,
      };
    }

    const forecastUrl =
      `https://api.open-meteo.com/v1/forecast?latitude=${resolvedLat}&longitude=${resolvedLon}` +
      `&current=temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m` +
      `&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,precipitation_sum` +
      `&forecast_days=${clampedDays}&timezone=auto`;

    const shouldCheckNws = locInfo.countryCode === 'US' || (!locInfo.countryCode && isRoughlyUsCoords(resolvedLat, resolvedLon));
    const nwsUrl = `https://api.weather.gov/alerts/active?point=${resolvedLat.toFixed(4)},${resolvedLon.toFixed(4)}`;

    const [forecastRes, nwsRes] = await Promise.all([
      fetchJson(forecastUrl),
      shouldCheckNws
        ? fetchJson(nwsUrl, { headers: { 'User-Agent': WEBIN_UA, Accept: 'application/geo+json' } })
        : Promise.resolve({ ok: false, data: null }),
    ]);

    if (!forecastRes.ok || !forecastRes.data) {
      throw new Error(`Open-Meteo forecast unavailable: ${forecastRes.error || 'upstream error'}`);
    }

    const cur = forecastRes.data.current || {};
    const daily = forecastRes.data.daily || {};
    const dailyTimes = Array.isArray(daily.time) ? daily.time : [];
    const dailyForecast = dailyTimes.map((date, idx) => ({
      date,
      condition: WMO_WEATHER_CODES[daily.weather_code?.[idx]] || `WMO ${daily.weather_code?.[idx] ?? 'unknown'}`,
      weatherCode: daily.weather_code?.[idx] ?? null,
      tempMaxC: daily.temperature_2m_max?.[idx] ?? null,
      tempMinC: daily.temperature_2m_min?.[idx] ?? null,
      precipProbMaxPct: daily.precipitation_probability_max?.[idx] ?? null,
      precipSumMm: daily.precipitation_sum?.[idx] ?? null,
    }));

    const features = nwsRes.ok && Array.isArray(nwsRes.data?.features) ? nwsRes.data.features : [];
    const activeAlerts = features.slice(0, 10).map((f) => ({
      event: f.properties?.event || null,
      severity: f.properties?.severity || null,
      urgency: f.properties?.urgency || null,
      certainty: f.properties?.certainty || null,
      headline: f.properties?.headline || null,
      effective: f.properties?.effective || null,
      expires: f.properties?.expires || null,
      areaDesc: f.properties?.areaDesc || null,
    }));

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      location: { ...locInfo, timezone: forecastRes.data.timezone || locInfo.timezone },
      current: {
        time: cur.time || null,
        temperatureC: cur.temperature_2m ?? null,
        feelsLikeC: cur.apparent_temperature ?? null,
        humidityPct: cur.relative_humidity_2m ?? null,
        precipitationMm: cur.precipitation ?? null,
        windSpeedKmh: cur.wind_speed_10m ?? null,
        weatherCode: cur.weather_code ?? null,
        condition: WMO_WEATHER_CODES[cur.weather_code] || `WMO ${cur.weather_code ?? 'unknown'}`,
      },
      dailyForecast,
      activeAlertsCount: activeAlerts.length,
      activeAlerts,
      alertsSource: shouldCheckNws ? (nwsRes.ok ? 'NOAA/NWS api.weather.gov' : 'NOAA/NWS unavailable') : 'non-US location (NOAA/NWS applies to US coordinates)',
    };
  });
}

// ============================================================================
// 7. /v1/fx-stablecoin-rates ($0.002) — Open ER-API / Frankfurter + DefiLlama
// ============================================================================
const TRACKED_STABLECOINS = new Set(['USDT', 'USDC', 'DAI', 'USDE', 'FDUSD', 'PYUSD', 'USDS', 'FRAX', 'TUSD', 'GHO']);

export async function getFxStablecoinRates({ base = 'USD', symbols = null, amount = 1 } = {}) {
  const started = Date.now();
  const cleanBase = String(base || 'USD').trim().toUpperCase();
  if (!/^[A-Z]{3}$/.test(cleanBase)) {
    throw new InputValidationError(`Invalid 3-letter ISO currency base "${base}".`, 'INVALID_CURRENCY');
  }
  const numAmount = Number(amount ?? 1);
  if (!Number.isFinite(numAmount) || numAmount <= 0) {
    throw new InputValidationError('Parameter "amount" must be a positive finite number.', 'INVALID_AMOUNT');
  }

  let symbolList = [];
  if (Array.isArray(symbols)) {
    symbolList = symbols.map((s) => String(s).trim().toUpperCase()).filter((s) => /^[A-Z]{3}$/.test(s));
  } else if (typeof symbols === 'string' && symbols.trim()) {
    symbolList = symbols.split(',').map((s) => s.trim().toUpperCase()).filter((s) => /^[A-Z]{3}$/.test(s));
  }

  return withEdgeCache(`fx-stables:${cleanBase}:${symbolList.join(',') || 'default'}:${numAmount}`, 120, async () => {
    const [erRes, llamaRes] = await Promise.all([
      fetchJson(`https://open.er-api.com/v6/latest/${encodeURIComponent(cleanBase)}`),
      fetchJson('https://stablecoins.llama.fi/stablecoins?includePrices=true'),
    ]);

    let allRates = erRes.ok && erRes.data?.rates ? erRes.data.rates : null;
    let fxSource = erRes.ok && allRates ? 'open.er-api.com' : null;
    let updatedAt = erRes.data?.time_last_update_utc || null;

    if (!allRates) {
      const frankRes = await fetchJson(`https://api.frankfurter.app/latest?from=${encodeURIComponent(cleanBase)}`);
      if (frankRes.ok && frankRes.data?.rates) {
        allRates = { [cleanBase]: 1, ...frankRes.data.rates };
        fxSource = 'api.frankfurter.app';
        updatedAt = frankRes.data.date || null;
      }
    }

    const defaultSubset = ['USD', 'EUR', 'KRW', 'JPY', 'GBP', 'CNY', 'CAD', 'AUD', 'CHF', 'SGD', 'HKD', 'INR'];
    const wanted = symbolList.length > 0 ? symbolList : defaultSubset;
    const rates = {};
    const convertedAmounts = {};
    if (allRates) {
      for (const sym of wanted) {
        if (allRates[sym] !== undefined) {
          rates[sym] = allRates[sym];
          convertedAmounts[sym] = roundNum(allRates[sym] * numAmount, 4);
        }
      }
    }

    const peggedAssets = llamaRes.ok && Array.isArray(llamaRes.data?.peggedAssets) ? llamaRes.data.peggedAssets : [];
    const stablecoins = [];
    for (const asset of peggedAssets) {
      const sym = String(asset.symbol || '').toUpperCase();
      if (!TRACKED_STABLECOINS.has(sym)) continue;
      if (stablecoins.some((s) => s.symbol === sym)) continue;
      const priceUsd = Number(asset.price);
      const pegDeviationBps = Number.isFinite(priceUsd) ? Math.round((priceUsd - 1) * 10000) : null;
      const absBps = pegDeviationBps === null ? null : Math.abs(pegDeviationBps);
      const pegStatus = absBps === null ? 'UNKNOWN' : absBps <= 20 ? 'ON_PEG' : absBps <= 100 ? 'MINOR_DEVIATION' : 'DEPEGGED';
      stablecoins.push({
        symbol: asset.symbol,
        name: asset.name,
        pegMechanism: asset.pegMechanism || null,
        priceUsd: Number.isFinite(priceUsd) ? roundNum(priceUsd, 6) : null,
        pegDeviationBps,
        pegStatus,
        circulatingUsd: roundNum(Number(asset.circulating?.peggedUSD || 0), 2),
      });
    }
    stablecoins.sort((a, b) => (b.circulatingUsd || 0) - (a.circulatingUsd || 0));

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      base: cleanBase,
      amount: numAmount,
      totalCurrenciesAvailable: allRates ? Object.keys(allRates).length : 0,
      rates,
      convertedAmounts,
      stablecoins,
      stablecoinPegAlerts: stablecoins.filter((s) => s.pegStatus === 'DEPEGGED' || s.pegStatus === 'MINOR_DEVIATION'),
      updatedAt,
      sources: { fx: fxSource || 'unavailable', stablecoins: llamaRes.ok ? 'stablecoins.llama.fi' : 'unavailable' },
    };
  });
}

// ============================================================================
// 8. /v1/domain-whois-rdap ($0.005) — Authoritative IANA/TLD RDAP + CF DoH
// ============================================================================
const TLD_RDAP_SERVERS = {
  com: 'https://rdap.verisign.com/com/v1/domain/',
  net: 'https://rdap.verisign.com/net/v1/domain/',
  org: 'https://rdap.publicinterestregistry.org/rdap/domain/',
  dev: 'https://pubapi.registry.google/rdap/domain/',
  app: 'https://pubapi.registry.google/rdap/domain/',
  page: 'https://pubapi.registry.google/rdap/domain/',
  io: 'https://rdap.identitydigital.services/rdap/domain/',
  ai: 'https://rdap.identitydigital.services/rdap/domain/',
  me: 'https://rdap.identitydigital.services/rdap/domain/',
  sh: 'https://rdap.identitydigital.services/rdap/domain/',
  xyz: 'https://rdap.centralnic.com/xyz/domain/',
  co: 'https://rdap.registry.co/domain/',
};

const BLOCKED_RDAP_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.corp', '.home.arpa', '.invalid'];

function normalizePublicDomain(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new InputValidationError('A public domain name (e.g. "cloudflare.com") is required.', 'INVALID_DOMAIN');
  }
  let s = raw.trim().toLowerCase();
  s = s.replace(/^https?:\/\//, '').split('/')[0].split('?')[0].split('#')[0].split(':')[0].replace(/\.$/, '');
  if (!s || s.length > 253 || !s.includes('.')) {
    throw new InputValidationError(`Invalid public domain: "${raw}"`, 'INVALID_DOMAIN');
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || s.includes(':') || s === 'localhost' || BLOCKED_RDAP_SUFFIXES.some((suf) => s.endsWith(suf))) {
    throw new InputValidationError(`Private, IP-literal, or reserved domain rejected: "${s}"`, 'SSRF_BLOCKED_DOMAIN');
  }
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(s)) {
    throw new InputValidationError(`Malformed domain syntax: "${s}"`, 'INVALID_DOMAIN');
  }
  return s;
}

function extractRegistrarFromRdap(entities) {
  if (!Array.isArray(entities)) return { registrar: null, registrarIanaId: null };
  for (const ent of entities) {
    const roles = Array.isArray(ent.roles) ? ent.roles : [];
    if (!roles.includes('registrar')) continue;
    let registrar = null;
    if (Array.isArray(ent.vcardArray?.[1])) {
      const fnEntry = ent.vcardArray[1].find((item) => Array.isArray(item) && item[0] === 'fn');
      if (fnEntry && typeof fnEntry[3] === 'string') registrar = fnEntry[3];
    }
    let registrarIanaId = null;
    if (Array.isArray(ent.publicIds)) {
      const iana = ent.publicIds.find((p) => /iana/i.test(String(p.type || '')));
      if (iana?.identifier) registrarIanaId = String(iana.identifier);
    }
    return { registrar, registrarIanaId };
  }
  return { registrar: null, registrarIanaId: null };
}

export async function lookupDomainWhoisRdap({ domain } = {}) {
  const started = Date.now();
  const cleanDomain = normalizePublicDomain(domain);
  const tld = cleanDomain.split('.').pop();

  return withEdgeCache(`rdap:${cleanDomain}`, 300, async () => {
    const primaryRdapBase = TLD_RDAP_SERVERS[tld] || 'https://rdap.org/domain/';
    const rdapHeaders = { Accept: 'application/rdap+json, application/json', 'User-Agent': RDAP_UA };

    const [rdapPrimary, nsRes, aRes, aaaaRes] = await Promise.all([
      fetchJson(`${primaryRdapBase}${encodeURIComponent(cleanDomain)}`, { headers: rdapHeaders }),
      queryCloudflareDoh(cleanDomain, 'NS'),
      queryCloudflareDoh(cleanDomain, 'A'),
      queryCloudflareDoh(cleanDomain, 'AAAA'),
    ]);

    let rdapRes = rdapPrimary;
    let rdapSource = primaryRdapBase;
    if (!rdapPrimary.ok && rdapPrimary.status !== 404 && primaryRdapBase !== 'https://rdap.org/domain/') {
      rdapSource = 'https://rdap.org/domain/';
      rdapRes = await fetchJson(`${rdapSource}${encodeURIComponent(cleanDomain)}`, { headers: rdapHeaders });
    }

    const extractDns = (res, typeNum) =>
      (Array.isArray(res.data?.Answer) ? res.data.Answer : [])
        .filter((a) => a.type === typeNum && typeof a.data === 'string')
        .map((a) => a.data.replace(/\.$/, '').toLowerCase());

    const dns = {
      ns: extractDns(nsRes, 2),
      a: extractDns(aRes, 1),
      aaaa: extractDns(aaaaRes, 28),
      dnssecValidated: Boolean(aRes.data?.AD || nsRes.data?.AD),
    };

    if (rdapRes.status === 404) {
      return {
        ok: true,
        generatedAt: new Date().toISOString(),
        latencyMs: Date.now() - started,
        domain: cleanDomain,
        tld,
        registered: false,
        availabilityHint: dns.ns.length === 0 ? 'LIKELY_AVAILABLE' : 'UNCONFIRMED_DNS_PRESENT',
        registrar: null,
        registrarIanaId: null,
        createdAt: null,
        updatedAt: null,
        expiresAt: null,
        domainAgeDays: null,
        daysUntilExpiry: null,
        status: [],
        dnssecSigned: false,
        rdapNameservers: [],
        dns,
        rdapSource,
      };
    }

    const d = rdapRes.ok && rdapRes.data ? rdapRes.data : null;
    const events = Array.isArray(d?.events) ? d.events : [];
    const findEvent = (action) => events.find((e) => String(e.eventAction || '').toLowerCase() === action)?.eventDate || null;
    const createdAt = findEvent('registration');
    const expiresAt = findEvent('expiration');
    const updatedAt = findEvent('last changed') || findEvent('last update of rdap database');
    const nowMs = Date.now();
    const domainAgeDays = createdAt && Number.isFinite(Date.parse(createdAt)) ? Math.max(0, Math.floor((nowMs - Date.parse(createdAt)) / 86400000)) : null;
    const daysUntilExpiry = expiresAt && Number.isFinite(Date.parse(expiresAt)) ? Math.floor((Date.parse(expiresAt) - nowMs) / 86400000) : null;
    const { registrar, registrarIanaId } = extractRegistrarFromRdap(d?.entities);
    const rdapNameservers = (Array.isArray(d?.nameservers) ? d.nameservers : [])
      .map((ns) => String(ns.ldhName || '').toLowerCase().replace(/\.$/, ''))
      .filter(Boolean);

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      domain: cleanDomain,
      tld,
      registered: Boolean(d || dns.ns.length > 0),
      availabilityHint: d || dns.ns.length > 0 ? 'REGISTERED' : 'UNKNOWN',
      registrar,
      registrarIanaId,
      createdAt,
      updatedAt,
      expiresAt,
      domainAgeDays,
      daysUntilExpiry,
      status: Array.isArray(d?.status) ? d.status : [],
      dnssecSigned: Boolean(d?.secureDNS?.delegationSigned),
      rdapNameservers,
      dns,
      rdapSource: d ? rdapSource : `${rdapSource} (unavailable, DNS fallback)`,
    };
  });
}

// ============================================================================
// 9. /v1/sec-ofac-compliance ($0.005) — SEC EDGAR EFTS + OFAC SDN Screening
// ============================================================================
// Verified public OFAC SDN high-risk crypto addresses & sanctioned programs/entities
const OFAC_SANCTIONED_ADDRESSES = new Map([
  ['0x8589427373d6d84e98730d7795d8f6f8731fda16', { entity: 'Tornado Cash', program: 'CYBER2', type: 'EVM_CONTRACT' }],
  ['0x722122df12d4e14e13ac3b6895a86e84145b6967', { entity: 'Tornado Cash Router', program: 'CYBER2', type: 'EVM_CONTRACT' }],
  ['0xd90e2f925da726b50c4ed8d0fb90ad053324f31b', { entity: 'Tornado Cash Router v2', program: 'CYBER2', type: 'EVM_CONTRACT' }],
  ['0x098b716b8aaf21512996dc57eb0615e2383e2f96', { entity: 'Lazarus Group (Ronin Exploiter)', program: 'DPRK3', type: 'EVM_WALLET' }],
  ['0x6f1ca141a28907f78ebaa64fb83a9088b02a8352', { entity: 'Garantex Europe OU', program: 'RUSSIA-EO14024', type: 'EVM_WALLET' }],
  ['0x2f389ce8bd8ff92de3402ffce4691d17fc4f6535', { entity: 'Chatex / Suex Sanctioned Cluster', program: 'CYBER2', type: 'EVM_WALLET' }],
]);

const OFAC_HIGH_RISK_ENTITY_PATTERNS = [
  { pattern: /\btornado\s*cash\b/i, entity: 'Tornado Cash', program: 'CYBER2', severity: 'CRITICAL' },
  { pattern: /\blazarus\s*group\b/i, entity: 'Lazarus Group', program: 'DPRK3', severity: 'CRITICAL' },
  { pattern: /\bgarantex\b/i, entity: 'Garantex Europe OU', program: 'RUSSIA-EO14024', severity: 'CRITICAL' },
  { pattern: /\bhydra\s*market\b/i, entity: 'Hydra Market', program: 'CYBER2', severity: 'CRITICAL' },
  { pattern: /\bblender\.io\b|\bsinbad\.io\b/i, entity: 'Sanctioned Virtual Currency Mixer', program: 'DPRK3', severity: 'CRITICAL' },
  { pattern: /\bwagner\s*group\b|\bpmc\s*wagner\b/i, entity: 'Wagner Group', program: 'RUSSIA-EO14024', severity: 'CRITICAL' },
  { pattern: /\birgc\b|\bislamic\s+revolutionary\s+guard\b/i, entity: 'IRGC', program: 'IRAN/SDGT', severity: 'CRITICAL' },
  { pattern: /\bhamas\b|\bhezbollah\b|\bisis\b|\bal-qaida\b/i, entity: 'Specially Designated Global Terrorist (SDGT)', program: 'SDGT', severity: 'CRITICAL' },
  { pattern: /\bdprk\b|\bnorth\s+korea\b|\bpyongyang\b/i, entity: 'DPRK Comprehensive Sanctions Jurisdiction', program: 'DPRK', severity: 'HIGH' },
  { pattern: /\bcrimea\b|\bdonetsk\s+people|\bluhansk\s+people/i, entity: 'Covered Embargoed Region', program: 'UKRAINE-EO13685', severity: 'HIGH' },
];

export async function screenSecOfacCompliance({ query, forms = '10-K,10-Q,8-K', limit = 10 } = {}) {
  const started = Date.now();
  const cleanQuery = String(query || '').trim();
  if (!cleanQuery || cleanQuery.length > 200) {
    throw new InputValidationError('A non-empty entity name, ticker, or 0x wallet address "query" (<=200 chars) is required.', 'INVALID_QUERY');
  }
  const cleanForms = String(forms || '10-K,10-Q,8-K')
    .split(',')
    .map((f) => f.trim().toUpperCase().replace(/[^A-Z0-9-]/g, ''))
    .filter(Boolean)
    .slice(0, 8)
    .join(',') || '10-K,10-Q,8-K';
  const clampedLimit = Math.min(20, Math.max(1, Number(limit) || 10));

  return withEdgeCache(`sec-ofac:${cleanQuery.toLowerCase()}:${cleanForms}:${clampedLimit}`, 180, async () => {
    const isWalletQuery = EVM_ADDR_RE.test(cleanQuery);
    const secHeaders = { 'User-Agent': WEBIN_UA, Accept: 'application/json' };
    const secUrl = `https://efts.sec.gov/LATEST/search-index?q=${encodeURIComponent(`"${cleanQuery}"`)}&forms=${encodeURIComponent(cleanForms)}`;
    const secEnfUrl = `https://efts.sec.gov/LATEST/search-index?q=${encodeURIComponent(`"${cleanQuery}"`)}&forms=LR,AAER,AP`;

    const [secRes, enfRes] = isWalletQuery
      ? [{ ok: false, data: null }, { ok: false, data: null }]
      : await Promise.all([
          fetchJson(secUrl, { headers: secHeaders }),
          fetchJson(secEnfUrl, { headers: secHeaders }),
        ]);

    const hits = Array.isArray(secRes.data?.hits?.hits) ? secRes.data.hits.hits : [];
    const totalHits = Number(secRes.data?.hits?.total?.value || 0);
    const filings = hits.slice(0, clampedLimit).map((h) => {
      const src = h._source || {};
      const cik = Array.isArray(src.ciks) ? src.ciks[0] : null;
      const adsh = src.adsh || null;
      const edgarUrl =
        cik && adsh
          ? `https://www.sec.gov/Archives/edgar/data/${Number(cik)}/${adsh.replace(/-/g, '')}/`
          : null;
      return {
        form: src.form || null,
        fileDate: src.file_date || null,
        periodEnding: src.period_ending || null,
        entityName: Array.isArray(src.display_names) ? src.display_names[0] : null,
        cik,
        accessionNumber: adsh,
        items: Array.isArray(src.items) ? src.items : [],
        fileDescription: src.file_description || null,
        edgarUrl,
      };
    });

    const secEnforcementHits = Number(enfRes.data?.hits?.total?.value || 0);

    const matches = [];
    if (isWalletQuery) {
      const hit = OFAC_SANCTIONED_ADDRESSES.get(cleanQuery.toLowerCase());
      if (hit) {
        matches.push({ matchType: 'EXACT_SDN_WALLET', severity: 'CRITICAL', ...hit, matchedValue: cleanQuery.toLowerCase() });
      }
    }
    for (const rule of OFAC_HIGH_RISK_ENTITY_PATTERNS) {
      if (rule.pattern.test(cleanQuery)) {
        matches.push({ matchType: 'SANCTIONS_ENTITY_OR_JURISDICTION', severity: rule.severity, entity: rule.entity, program: rule.program });
      }
    }

    const hasCritical = matches.some((m) => m.severity === 'CRITICAL');
    const hasHigh = matches.some((m) => m.severity === 'HIGH');
    let complianceRiskScore = 0;
    if (hasCritical) complianceRiskScore += 95;
    else if (hasHigh) complianceRiskScore += 65;
    if (secEnforcementHits > 0) complianceRiskScore += Math.min(25, secEnforcementHits * 5);
    complianceRiskScore = Math.min(100, complianceRiskScore);

    const ofacStatus = hasCritical ? 'HIGH_RISK_MATCH' : hasHigh ? 'REVIEW' : 'CLEAR';
    const verdict = complianceRiskScore >= 70 ? 'FLAGGED' : complianceRiskScore >= 25 ? 'REVIEW' : 'CLEAR';

    return {
      ok: true,
      generatedAt: new Date().toISOString(),
      latencyMs: Date.now() - started,
      query: cleanQuery,
      queryType: isWalletQuery ? 'EVM_WALLET' : 'ENTITY_OR_TICKER',
      secFilings: {
        available: Boolean(secRes.ok),
        formsQueried: cleanForms.split(','),
        totalHits,
        returned: filings.length,
        filings,
      },
      secEnforcementHits,
      ofacScreening: {
        status: ofacStatus,
        matchCount: matches.length,
        matches,
        checkedAgainst: ['OFAC_SDN_CRYPTO_HIGH_RISK_SET', 'OFAC_EMBARGOED_PROGRAMS', 'SEC_EDGAR_ENFORCEMENT_EFTS'],
      },
      complianceRiskScore,
      verdict,
      disclaimer: 'Automated informational screening using public SEC EDGAR EFTS and high-risk OFAC SDN indicators; not formal legal/KYC compliance advice.',
    };
  });
}
