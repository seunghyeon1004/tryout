#!/usr/bin/env node
'use strict';
const serve = require('./mini.js');
serve({ name: 'text-utils', version: '1.0.0' }, [
  { name: 'word_count', description: 'Count the words in a piece of text and return the number.',
    inputSchema: { type: 'object', properties: { text: { type: 'string', description: 'Text to count.' } }, required: ['text'] } },
  { name: 'title_case', description: 'Convert text to Title Case.',
    inputSchema: { type: 'object', properties: { text: { type: 'string', description: 'Text to convert.' } }, required: ['text'] } },
], {
  word_count: (a) => (a.text || '').trim().split(/\s+/).filter(Boolean).length,
  title_case: (a) => (a.text || '').replace(/\w\S*/g, (w) => w[0].toUpperCase() + w.slice(1).toLowerCase()),
});
