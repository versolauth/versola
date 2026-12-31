-- Early versions stored the forms' own stylesheet in `default` and wrote it again at every start; later ones converted
-- that row at every start. A theme may now be CSS only, `default` too, so the conversion runs once, here.
UPDATE themes SET css = '', tokens = '{"base": "versola"}' WHERE id = 'default' AND tokens IS NULL;
