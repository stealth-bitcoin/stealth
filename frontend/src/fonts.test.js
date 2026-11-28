import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, existsSync } from 'node:fs'
import { resolve, join, posix } from 'node:path'
import { build } from 'vite'

const root = resolve(__dirname, '..')
const FONT_HOSTS = /fonts\.googleapis\.com|fonts\.gstatic\.com/
const LICENSES = ['Inter-OFL.txt', 'JetBrainsMono-OFL.txt']

function cssFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return cssFiles(path)
    return entry.name.endsWith('.css') ? [path] : []
  })
}

function fontFaces() {
  const css = readFileSync(join(root, 'src/fonts.css'), 'utf8')
  return [...css.matchAll(/@font-face\s*\{([^}]*)\}/g)].map(([, body]) => ({
    family: body.match(/font-family:\s*'([^']+)'/)?.[1],
    weight: Number(body.match(/font-weight:\s*(\d+)/)?.[1]),
    urls: [...body.matchAll(/url\(([^)]+)\)/g)].map(([, url]) => url.replace(/['"]/g, '')),
  }))
}

describe('fonts', () => {
  it('loads nothing from Google Fonts in index.html or any stylesheet', () => {
    for (const file of [join(root, 'index.html'), ...cssFiles(join(root, 'src'))]) {
      expect(readFileSync(file, 'utf8'), file).not.toMatch(FONT_HOSTS)
    }
  })

  it('loads the font stylesheet from the app entry', () => {
    expect(readFileSync(join(root, 'src/main.jsx'), 'utf8')).toMatch(/import '\.\/fonts\.css'/)
  })

  it('declares Inter 400 to 700 and JetBrains Mono 400 and 500', () => {
    const declared = fontFaces().map(({ family, weight }) => `${family} ${weight}`).sort()
    expect(declared).toEqual([
      'Inter 400', 'Inter 500', 'Inter 600', 'Inter 700',
      'JetBrains Mono 400', 'JetBrains Mono 500',
    ])
  })

  it('points every font face at a local woff2 file that exists', () => {
    const faces = fontFaces()
    expect(faces.length).toBeGreaterThan(0)
    for (const { urls } of faces) {
      expect(urls.length).toBeGreaterThan(0)
      for (const url of urls) {
        expect(url).toMatch(/^\.\/assets\/fonts\/[\w-]+\.woff2$/)
        expect(existsSync(join(root, 'src', url)), url).toBe(true)
      }
    }
  })

  it('ships the OFL license of each family next to the font files', () => {
    const dir = join(root, 'src/assets/fonts')
    for (const license of LICENSES) {
      expect(readFileSync(join(dir, license), 'utf8')).toMatch(/SIL Open Font License, Version 1\.1/)
    }
  })

  it('puts each license next to the font files in the build', async () => {
    const { output } = await build({ root, logLevel: 'silent', build: { write: false } })
    const built = new Map(output.map((file) => [file.fileName, file.source]))
    const fontDirs = new Set([...built.keys()].filter((name) => name.endsWith('.woff2')).map((name) => posix.dirname(name)))
    expect(fontDirs.size).toBeGreaterThan(0)
    for (const dir of fontDirs) {
      for (const license of LICENSES) {
        const source = built.get(posix.join(dir, license))
        expect(source, posix.join(dir, license)).toBeDefined()
        expect(Buffer.from(source).toString('utf8')).toBe(readFileSync(join(root, 'src/assets/fonts', license), 'utf8'))
      }
    }
  }, 30_000)
})
