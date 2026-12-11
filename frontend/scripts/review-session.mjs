import { createInterface } from 'node:readline/promises'
import process from 'node:process'
import { pathToFileURL } from 'node:url'
import { chromium } from 'playwright'

function isLocal(url) {
  return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
}

export function reviewResponse(headers) {
  const cookies = headers.filter(({ name }) => name.toLowerCase() === 'set-cookie')
  const cache = headers
    .filter(({ name }) => name.toLowerCase() === 'cache-control')
    .flatMap(({ value }) => value.split(',').map((directive) => directive.trim().toLowerCase().split('=')[0]))
  return {
    cookies: cookies.map(({ value }) => {
      const attributes = value.split(';').slice(1).map((attribute) => attribute.trim().toLowerCase())
      const sameSite = attributes.find((attribute) => attribute.startsWith('samesite='))?.split('=')[1]
      return {
        secure: attributes.includes('secure'),
        httpOnly: attributes.includes('httponly'),
        sameSite: ['lax', 'strict', 'none'].includes(sameSite) ? sameSite : 'not specified or invalid',
      }
    }),
    cache: {
      noStore: cache.includes('no-store'),
      private: cache.includes('private'),
      public: cache.includes('public'),
      noCache: cache.includes('no-cache'),
    },
  }
}

export function summarizeSessionReview(responses) {
  const cookies = responses.signIn.flatMap((response) => response.cookies ?? [])
  const publicCandidates = responses.privatePage.filter((response) =>
    response.status >= 200 && response.status < 300 && response.cache?.public,
  ).length
  return {
    cookieHeadersObservedAtSignIn: cookies.length,
    cookiesWithoutSecure: cookies.filter((cookie) => !cookie.secure).length,
    cookiesWithoutHttpOnly: cookies.filter((cookie) => !cookie.httpOnly).length,
    cookiesWithoutExplicitSameSite: cookies.filter((cookie) => cookie.sameSite === 'not specified or invalid').length,
    publicCacheResponsesDuringPrivatePageStep: publicCandidates,
    interpretation: 'Review cookies for their purpose and confirm which responses contain private data.',
  }
}

async function run(target) {
  const url = new URL(target)
  if (!(url.protocol === 'https:' || (url.protocol === 'http:' && isLocal(url))) || url.username || url.password) {
    throw new Error('Use an HTTPS test URL or local loopback HTTP. Keep credentials out of the URL.')
  }
  const browser = await chromium.launch({ headless: false, channel: 'msedge' })
  const terminal = createInterface({ input: process.stdin, output: process.stderr })
  try {
    const context = await browser.newContext()
    await context.route('**/*', (route) => {
      const destination = new URL(route.request().url())
      if (destination.protocol === 'http:' && !isLocal(destination)) return route.abort()
      return route.continue()
    })
    const page = await context.newPage()
    const responses = { signIn: [], privatePage: [], signOut: [] }
    const pending = new Set()
    let phase = null
    page.on('response', (response) => {
      const currentPhase = phase
      const requestType = response.request().resourceType()
      if (!currentPhase || new URL(response.url()).origin !== url.origin ||
          !['document', 'fetch', 'xhr'].includes(requestType) || responses[currentPhase].length >= 100) return
      const item = { status: response.status(), type: requestType }
      responses[currentPhase].push(item)
      const inspection = response.headersArray().then((headers) => {
        Object.assign(item, reviewResponse(headers))
      }).catch(() => {
        item.headerInspection = 'Unavailable'
      }).finally(() => pending.delete(inspection))
      pending.add(inspection)
    })

    await page.goto(url.href, { waitUntil: 'domcontentloaded' })
    phase = 'signIn'
    await terminal.question('Sign in with a disposable test account, then press Enter here. ')
    phase = 'privatePage'
    await terminal.question('Open one private page, then press Enter here. ')
    const cookiesBefore = (await context.cookies(url.origin)).length
    phase = 'signOut'
    await terminal.question('Sign out normally, then press Enter here. ')
    phase = null
    await Promise.allSettled(pending)
    const cookiesAfter = (await context.cookies(url.origin)).length
    console.log(JSON.stringify({
      review: 'sarmat-session-headers-v1',
      origin: url.origin,
      responses,
      observations: summarizeSessionReview(responses),
      cookiesBeforeSignOut: cookiesBefore,
      cookiesAfterSignOut: cookiesAfter,
      serverSessionInvalidation: 'Not tested',
    }, null, 2))
  } finally {
    terminal.close()
    await browser.close()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const target = process.argv[2]
  if (!target || target === '--help') {
    console.log('Usage: node scripts/review-session.mjs https://your-uat.example/login')
  } else {
    run(target).catch((error) => {
      console.error(error.message)
      process.exitCode = 1
    })
  }
}
