'use strict'

const path = require('path')

const EXTERNAL_MODULES = [
    'tabby-core',
    'tabby-settings',
    '@angular/core',
    '@angular/common',
    '@angular/forms',
    '@angular/platform-browser',
    '@ng-bootstrap/ng-bootstrap',
    'rxjs',
    'keytar',
    '@electron/remote',
    'electron',
]

module.exports = {
    target: 'node',
    mode: 'production',
    entry: './src/index.ts',
    devtool: 'source-map',
    output: {
        path: path.resolve(__dirname, 'dist'),
        filename: 'index.js',
        libraryTarget: 'umd',
        globalObject: 'this',
    },
    resolve: {
        extensions: ['.ts', '.js'],
    },
    module: {
        rules: [
            {
                test: /\.ts$/,
                loader: 'ts-loader',
                exclude: /node_modules/,
                options: { transpileOnly: false },
            },
        ],
    },
    externals: [
        ({ request }, callback) => {
            if (!request) {
                return callback()
            }
            if (EXTERNAL_MODULES.includes(request)) {
                return callback(null, 'commonjs ' + request)
            }
            if (request === 'cpu-features' || request.endsWith('.node')) {
                // Optional native accelerators: ssh2 falls back to pure JS when these fail.
                return callback(null, 'commonjs ' + request)
            }
            return callback()
        },
    ],
    optimization: {
        minimize: false,
    },
    performance: { hints: false },
    stats: { errorDetails: true },
}
