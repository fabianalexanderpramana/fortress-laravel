@props([
    'key' => config('secure-form.messages.error_key', 'secure_form'),
    'injectionKey' => config('secure-form.messages.injection_error_key', 'secure_form_injection'),
])

@if ($errors->has($key))
    <div {{ $attributes->merge([
        'class' => 'mb-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-800 dark:bg-red-900/30 dark:text-red-300',
    ]) }}>
        {{ $errors->first($key) }}
    </div>
@elseif ($errors->has($injectionKey))
    <div {{ $attributes->merge([
        'class' => 'mb-4 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-900/30 dark:text-amber-200',
    ]) }}>
        {{ $errors->first($injectionKey) }}
    </div>
@endif
